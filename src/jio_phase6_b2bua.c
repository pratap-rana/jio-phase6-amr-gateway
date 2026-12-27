/*
 * jio_phase6_b2bua.c — Phase 8.1 Hardened Standalone JioFiber B2BUA
 *
 * Security & Media Features:
 *  - Secret-file / systemd credential loading (SIP_PASSWORD_FILE, LOCAL_AUTH_PASS_FILE)
 *    with immediate memory/env wiping (no CLI password arguments)
 *  - Explicit LAN interface binding (BIND_IP, defaults to 127.0.0.1) for SIP & RTP (4000-4050)
 *  - Source IP ACL (LOCAL_ALLOW_IP) rejecting unauthorized peers with 403 Forbidden
 *  - Local SIP Digest authentication (MD5, RFC 2617/3261) on REGISTER and INVITE
 *  - Upstream Jio IMS/JUICE TLS (:5068) with RFC 5626 (+sip.instance, reg-id=1)
 *  - Bidirectional AMR-NB / AMR-WB <-> PCMU / PCMA transcoding (20ms framing, VAD=0, PLC=1)
 *  - RFC 2833 / 4733 DTMF relay via on_dtmf_digit()
 */

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <mmsystem.h>
#pragma comment(lib, "winmm.lib")
#pragma comment(lib, "ws2_32.lib")
#else
#include <unistd.h>
#include <signal.h>
#endif

#include <pjsua-lib/pjsua.h>
#include <pjlib-util/md5.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define THIS_FILE "jio_phase6_b2bua.c"
#define MAX_CALLS 16

static pjsua_acc_id g_jio_acc = PJSUA_INVALID_ID;
static pjsua_acc_id g_loc_acc = PJSUA_INVALID_ID;
static pjsua_transport_id g_udp_tid = PJSUA_INVALID_ID;
static pjsua_transport_id g_tls_tid = PJSUA_INVALID_ID;

static pjsua_call_id g_peer[MAX_CALLS];
static char g_registered_contact[256] = {0};
static char g_asterisk_ip[128] = {0};
static char g_local_allow_ip[128] = {0};
static char g_bind_ip[64] = {0};
static char g_local_auth_user[128] = {0};
static char g_local_auth_pass[128] = {0};
static char g_local_realm[128] = "jio-b2bua.local";
static char g_local_nonce[64] = {0};
static char g_dest_to_local[256] = {0};
static char g_dest_to_upstream_tmpl[256] = {0};
static char g_realm[128] = {0};
static char g_instance_quoted[128] = {0};
static int g_local_registrar = 1;
static int g_local_auth_disabled = 0;
static int g_early_answer = 0;
static volatile int g_running = 1;

static void secure_wipe(void *ptr, size_t len) {
    volatile unsigned char *p = (volatile unsigned char *)ptr;
    while (len--) *p++ = 0;
}

static const char *env_or(const char *k, const char *def) {
    const char *v = getenv(k);
    return (v && *v) ? v : def;
}

/* Load secret from <ENV>_FILE (or systemd CREDENTIALS_DIRECTORY) with fallback to <ENV> + immediate wipe */
static int load_secret(const char *file_env, const char *cred_name, const char *raw_env, char *out, size_t outsz) {
    out[0] = '\0';
    const char *fpath = getenv(file_env);
    char cred_path[512] = {0};
    if ((!fpath || !*fpath) && cred_name) {
        const char *cdir = getenv("CREDENTIALS_DIRECTORY");
        if (cdir && *cdir) {
            snprintf(cred_path, sizeof(cred_path), "%s/%s", cdir, cred_name);
            fpath = cred_path;
        }
    }
    if (fpath && *fpath) {
        FILE *f = fopen(fpath, "rb");
        if (f) {
            size_t n = fread(out, 1, outsz - 1, f);
            int extra = (n == outsz - 1) ? fgetc(f) : EOF;
            fclose(f);
            if (extra != EOF && extra != '\n' && extra != '\r' && extra != ' ') {
                secure_wipe(out, outsz);
                return 0;
            }
            out[n] = '\0';
            while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ')) {
                out[--n] = '\0';
            }
            return out[0] != '\0';
        }
    }
    char *ev = getenv(raw_env);
    if (ev && *ev) {
        snprintf(out, outsz, "%s", ev);
        size_t evlen = strlen(ev);
        secure_wipe(ev, evlen);
#ifndef _WIN32
        unsetenv(raw_env);
#else
        _putenv_s(raw_env, "");
#endif
        return out[0] != '\0';
    }
    return 0;
}

static void md5_hex(const char *in, char out[33]) {
    pj_md5_context ctx;
    pj_uint8_t digest[16];
    pj_md5_init(&ctx);
    pj_md5_update(&ctx, (const pj_uint8_t *)in, (unsigned)strlen(in));
    pj_md5_final(&ctx, digest);
    for (int i = 0; i < 16; ++i) sprintf(out + i * 2, "%02x", digest[i]);
    out[32] = '\0';
}

static int copy_pj_str_checked(const pj_str_t *src, char *dst, size_t dstsz) {
    if (!dst || dstsz == 0) return 0;
    dst[0] = '\0';
    if (!src || !src->ptr || src->slen <= 0 || (size_t)src->slen >= dstsz) return 0;
    memcpy(dst, src->ptr, (size_t)src->slen);
    dst[src->slen] = '\0';
    return 1;
}

static int verify_local_digest(pjsip_rx_data *rdata) {
    if (g_local_auth_disabled) return 1;
    if (!g_local_auth_user[0] || !g_local_auth_pass[0]) return 0;

    pjsip_authorization_hdr *auth = (pjsip_authorization_hdr *)pjsip_msg_find_hdr(
        rdata->msg_info.msg, PJSIP_H_AUTHORIZATION, NULL);
    if (!auth) return 0;
    if (pj_stricmp2(&auth->scheme, "digest") != 0) return 0;

    const pjsip_digest_credential *dig = &auth->credential.digest;
    if (dig->algorithm.slen > 0 && pj_stricmp2(&dig->algorithm, "MD5") != 0) return 0;

    char user[128], realm[128], nonce[128], uri[256], resp[64], qop[32], nc[32], cnonce[128];
    if (!copy_pj_str_checked(&dig->username, user, sizeof(user))) return 0;
    if (!copy_pj_str_checked(&dig->realm, realm, sizeof(realm))) return 0;
    if (!copy_pj_str_checked(&dig->nonce, nonce, sizeof(nonce))) return 0;
    if (!copy_pj_str_checked(&dig->uri, uri, sizeof(uri))) return 0;
    if (!copy_pj_str_checked(&dig->response, resp, sizeof(resp))) return 0;
    if (strlen(resp) != 32) return 0;

    qop[0] = nc[0] = cnonce[0] = '\0';
    if (dig->qop.slen > 0) {
        if (!copy_pj_str_checked(&dig->qop, qop, sizeof(qop))) return 0;
        if (pj_ansi_stricmp(qop, "auth") != 0) return 0;
        if (!copy_pj_str_checked(&dig->nc, nc, sizeof(nc))) return 0;
        if (!copy_pj_str_checked(&dig->cnonce, cnonce, sizeof(cnonce))) return 0;
    } else if (dig->nc.slen > 0 || dig->cnonce.slen > 0) {
        return 0;
    }

    if (strcmp(user, g_local_auth_user) != 0) return 0;
    if (strcmp(realm, g_local_realm) != 0) return 0;
    if (strcmp(nonce, g_local_nonce) != 0) return 0;

    char method_buf[32];
    int mlen = rdata->msg_info.msg->line.req.method.name.slen;
    if (mlen <= 0 || mlen >= (int)sizeof(method_buf)) return 0;
    memcpy(method_buf, rdata->msg_info.msg->line.req.method.name.ptr, (size_t)mlen);
    method_buf[mlen] = '\0';

    char s1[384], s2[384], s3[512], ha1[33], ha2[33], expected[33];
    snprintf(s1, sizeof(s1), "%s:%s:%s", g_local_auth_user, realm, g_local_auth_pass);
    md5_hex(s1, ha1);
    secure_wipe(s1, sizeof(s1));

    snprintf(s2, sizeof(s2), "%s:%s", method_buf, uri);
    md5_hex(s2, ha2);

    if (qop[0]) {
        snprintf(s3, sizeof(s3), "%s:%s:%s:%s:%s:%s", ha1, nonce, nc, cnonce, qop, ha2);
    } else {
        snprintf(s3, sizeof(s3), "%s:%s:%s", ha1, nonce, ha2);
    }
    md5_hex(s3, expected);
    return pj_ansi_stricmp(expected, resp) == 0;
}

static void send_401_challenge(pjsip_rx_data *rdata) {
    pjsip_tx_data *tdata = NULL;
    if (pjsip_endpt_create_response(pjsua_get_pjsip_endpt(), rdata, 401, NULL, &tdata) == PJ_SUCCESS && tdata) {
        char chal[256];
        snprintf(chal, sizeof(chal),
                 "Digest realm=\"%s\", nonce=\"%s\", qop=\"auth\", algorithm=MD5",
                 g_local_realm, g_local_nonce);
        pj_str_t hname = pj_str((char *)"WWW-Authenticate");
        pj_str_t hval = pj_str(chal);
        pjsip_generic_string_hdr *hdr = pjsip_generic_string_hdr_create(tdata->pool, &hname, &hval);
        if (hdr) pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)hdr);
        pjsip_endpt_send_response2(pjsua_get_pjsip_endpt(), rdata, tdata, NULL, NULL);
    }
}

static void send_simple_response(pjsip_rx_data *rdata, int code) {
    pjsip_tx_data *tdata = NULL;
    if (pjsip_endpt_create_response(pjsua_get_pjsip_endpt(), rdata, code, NULL, &tdata) == PJ_SUCCESS && tdata) {
        pjsip_endpt_send_response2(pjsua_get_pjsip_endpt(), rdata, tdata, NULL, NULL);
    }
}

static int is_allowed_local_src(pjsip_rx_data *rdata) {
    if (!rdata) return 1;
    if (g_local_allow_ip[0] && strcmp(rdata->pkt_info.src_name, g_local_allow_ip) != 0) {
        return 0;
    }
    if (g_asterisk_ip[0] && strcmp(rdata->pkt_info.src_name, g_asterisk_ip) != 0) {
        return 0;
    }
    return 1;
}

static void on_sig(int s) {
    (void)s;
    g_running = 0;
}

static void extract_user_part(const pj_str_t *uri, char *out, size_t outsz) {
    out[0] = '\0';
    if (!uri || !uri->ptr || uri->slen <= 0) return;
    char buf[512];
    int n = uri->slen < (int)sizeof(buf) - 1 ? (int)uri->slen : (int)sizeof(buf) - 1;
    memcpy(buf, uri->ptr, n);
    buf[n] = '\0';

    char *p = strstr(buf, "sip:");
    if (!p) p = strstr(buf, "sips:");
    if (p) {
        p = strchr(p, ':');
        if (p) p++;
    } else {
        p = buf;
    }
    char *at = strchr(p, '@');
    if (at) *at = '\0';
    char *gt = strchr(p, '>');
    if (gt) *gt = '\0';
    snprintf(out, outsz, "%s", p);
}

static int get_local_ip_for_dst(const pj_sockaddr *dst, char *ip_buf, int ip_buf_len) {
    pj_sock_t s = PJ_INVALID_SOCKET;
    int ok = 0;
    if (pj_sock_socket(pj_AF_INET(), pj_SOCK_DGRAM(), 0, &s) != PJ_SUCCESS) return 0;
    if (pj_sock_connect(s, dst, (int)pj_sockaddr_get_len(dst)) == PJ_SUCCESS) {
        pj_sockaddr local_addr;
        int addr_len = (int)sizeof(local_addr);
        pj_bzero(&local_addr, sizeof(local_addr));
        if (pj_sock_getsockname(s, &local_addr, &addr_len) == PJ_SUCCESS) {
            if (pj_sockaddr_print(&local_addr, ip_buf, ip_buf_len, 0) != NULL) {
                ok = (strcmp(ip_buf, "0.0.0.0") != 0 && ip_buf[0] != '\0');
            }
        }
    }
    pj_sock_close(s);
    return ok;
}

/* Local ACL, Digest Auth, REGISTER/OPTIONS/CANCEL handler */
static pj_bool_t on_rx_request_local(pjsip_rx_data *rdata) {
    if (!rdata || !rdata->tp_info.transport) return PJ_FALSE;
    if (rdata->tp_info.transport->key.type == PJSIP_TRANSPORT_TLS) return PJ_FALSE;

    pjsip_msg *msg = rdata->msg_info.msg;
    int method = msg->line.req.method.id;

    if (method == PJSIP_CANCEL_METHOD || pj_strcmp2(&msg->line.req.method.name, "CANCEL") == 0) {
        send_simple_response(rdata, 200);
        return PJ_FALSE;
    }

    if (!is_allowed_local_src(rdata)) {
        PJ_LOG(2, (THIS_FILE, "Blocked unauthorized local SIP %.*s from %s",
                   (int)msg->line.req.method.name.slen, msg->line.req.method.name.ptr,
                   rdata->pkt_info.src_name));
        send_simple_response(rdata, 403);
        return PJ_TRUE;
    }

    if (method == PJSIP_INVITE_METHOD) {
        if (!verify_local_digest(rdata)) {
            PJ_LOG(2, (THIS_FILE, "Rejected unauthenticated/invalid local INVITE from %s (401)",
                       rdata->pkt_info.src_name));
            send_401_challenge(rdata);
            return PJ_TRUE;
        }
        return PJ_FALSE;
    }

    if (!g_local_registrar) return PJ_FALSE;

    if (method == PJSIP_REGISTER_METHOD ||
        pj_strcmp2(&msg->line.req.method.name, "OPTIONS") == 0 ||
        pj_strcmp2(&msg->line.req.method.name, "SUBSCRIBE") == 0 ||
        pj_strcmp2(&msg->line.req.method.name, "PUBLISH") == 0) {

        if (method == PJSIP_REGISTER_METHOD && !verify_local_digest(rdata)) {
            PJ_LOG(2, (THIS_FILE, "Challenging local REGISTER from %s (401)", rdata->pkt_info.src_name));
            send_401_challenge(rdata);
            return PJ_TRUE;
        }

        pj_int32_t expires_val = 3600;
        pjsip_expires_hdr *req_exp = (pjsip_expires_hdr *)pjsip_msg_find_hdr(msg, PJSIP_H_EXPIRES, NULL);
        pjsip_contact_hdr *req_contact = (pjsip_contact_hdr *)pjsip_msg_find_hdr(msg, PJSIP_H_CONTACT, NULL);

        if (req_exp) {
            expires_val = req_exp->ivalue;
        } else if (req_contact && req_contact->expires != PJSIP_EXPIRES_NOT_SPECIFIED) {
            expires_val = (pj_int32_t)req_contact->expires;
        }

        if (method == PJSIP_REGISTER_METHOD) {
            if (expires_val == 0) {
                g_registered_contact[0] = '\0';
            } else if (req_contact && req_contact->uri) {
                char uri_buf[256];
                int len = pjsip_uri_print(PJSIP_URI_IN_CONTACT_HDR, req_contact->uri, uri_buf, sizeof(uri_buf) - 1);
                if (len > 0) {
                    uri_buf[len] = '\0';
                    snprintf(g_registered_contact, sizeof(g_registered_contact), "%s", uri_buf);
                    PJ_LOG(3, (THIS_FILE, "Local endpoint registered: %s (expires=%d)", g_registered_contact, expires_val));
                }
            }
        }

        pjsip_tx_data *tdata = NULL;
        if (pjsip_endpt_create_response(pjsua_get_pjsip_endpt(), rdata, 200, NULL, &tdata) == PJ_SUCCESS && tdata) {
            if (method == PJSIP_REGISTER_METHOD) {
                pjsip_to_hdr *req_to = (pjsip_to_hdr *)pjsip_msg_find_hdr(msg, PJSIP_H_TO, NULL);
                pjsip_to_hdr *res_to = (pjsip_to_hdr *)pjsip_msg_find_hdr(tdata->msg, PJSIP_H_TO, NULL);
                if (res_to && req_to && req_to->tag.slen == 0) res_to->tag.slen = 0;
            }
            if (req_contact) {
                pjsip_contact_hdr *res_contact = (pjsip_contact_hdr *)pjsip_hdr_clone(tdata->pool, req_contact);
                if (res_contact) {
                    res_contact->expires = expires_val;
                    pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)res_contact);
                }
            }
            pjsip_expires_hdr *res_exp = pjsip_expires_hdr_create(tdata->pool, expires_val);
            if (res_exp) pjsip_msg_add_hdr(tdata->msg, (pjsip_hdr *)res_exp);
            pjsip_endpt_send_response2(pjsua_get_pjsip_endpt(), rdata, tdata, NULL, NULL);
            return PJ_TRUE;
        }
    }
    return PJ_FALSE;
}

static pj_status_t on_tx_msg_rewrite(pjsip_tx_data *tdata) {
    if (!tdata || !tdata->msg || !tdata->tp_info.transport) return PJ_SUCCESS;

    if (tdata->tp_info.transport->key.type == PJSIP_TRANSPORT_TLS) {
        if (g_instance_quoted[0]) {
            pjsip_contact_hdr *contact = (pjsip_contact_hdr *)pjsip_msg_find_hdr(tdata->msg, PJSIP_H_CONTACT, NULL);
            if (contact && !contact->star) {
                pj_str_t inst_name = pj_str((char *)"+sip.instance");
                if (!pjsip_param_find(&contact->other_param, &inst_name)) {
                    pjsip_param *prm = PJ_POOL_ALLOC_T(tdata->pool, pjsip_param);
                    if (prm) {
                        pj_strdup2(tdata->pool, &prm->name, "+sip.instance");
                        pj_strdup2(tdata->pool, &prm->value, g_instance_quoted);
                        pj_list_insert_before(&contact->other_param, prm);
                    }
                }
            }
        }
        return PJ_SUCCESS;
    }

    if (tdata->tp_info.transport->key.type != PJSIP_TRANSPORT_UDP) return PJ_SUCCESS;
    if (tdata->tp_info.dst_addr.addr.sa_family != pj_AF_INET()) return PJ_SUCCESS;

    char ip_str[PJ_INET6_ADDRSTRLEN];
    if (!get_local_ip_for_dst(&tdata->tp_info.dst_addr, ip_str, sizeof(ip_str))) return PJ_SUCCESS;

    pj_str_t local_host;
    pj_strdup2(tdata->pool, &local_host, ip_str);
    pj_uint16_t local_port = (pj_uint16_t)tdata->tp_info.transport->local_name.port;

    pjsip_contact_hdr *contact = (pjsip_contact_hdr *)pjsip_msg_find_hdr(tdata->msg, PJSIP_H_CONTACT, NULL);
    if (contact && contact->uri && PJSIP_URI_SCHEME_IS_SIP(contact->uri)) {
        pjsip_sip_uri *sip_uri = (pjsip_sip_uri *)pjsip_uri_get_uri(contact->uri);
        if (sip_uri) {
            sip_uri->host = local_host;
            if (local_port > 0) sip_uri->port = local_port;
        }
    }

    if (tdata->msg->type == PJSIP_REQUEST_MSG &&
        tdata->msg->line.req.method.id == PJSIP_INVITE_METHOD) {
        pj_str_t h_xname = pj_str((char *)"X-Jio-Caller");
        pjsip_generic_string_hdr *x_hdr = (pjsip_generic_string_hdr *)pjsip_msg_find_hdr_by_name(tdata->msg, &h_xname, NULL);
        pjsip_from_hdr *from = PJSIP_MSG_FROM_HDR(tdata->msg);
        if (x_hdr && x_hdr->hvalue.slen > 0 && from && from->uri && PJSIP_URI_SCHEME_IS_SIP(from->uri)) {
            pjsip_sip_uri *from_uri = (pjsip_sip_uri *)pjsip_uri_get_uri(from->uri);
            if (from_uri) {
                pj_strdup(tdata->pool, &from_uri->user, &x_hdr->hvalue);
                pjsip_name_addr *na = pjsip_name_addr_create(tdata->pool);
                if (na) {
                    pj_strdup(tdata->pool, &na->display, &x_hdr->hvalue);
                    na->uri = (pjsip_uri *)from_uri;
                    from->uri = (pjsip_uri *)na;
                }
            }
        }
    }

    if (tdata->msg->body && tdata->msg->body->len > 0 &&
        pj_stricmp2(&tdata->msg->body->content_type.type, "application") == 0 &&
        pj_stricmp2(&tdata->msg->body->content_type.subtype, "sdp") == 0) {
        pjmedia_sdp_session *sdp = NULL;
        if (pjmedia_sdp_parse(tdata->pool, (char *)tdata->msg->body->data, tdata->msg->body->len, &sdp) == PJ_SUCCESS && sdp) {
            sdp->origin.addr = local_host;
            if (sdp->conn) sdp->conn->addr = local_host;
            for (unsigned mi = 0; mi < sdp->media_count; ++mi) {
                if (sdp->media[mi]->conn) sdp->media[mi]->conn->addr = local_host;
            }
            char sdp_buf[8192];
            int sdp_len = pjmedia_sdp_print(sdp, sdp_buf, sizeof(sdp_buf));
            if (sdp_len > 0 && sdp_len < (int)sizeof(sdp_buf)) {
                char *new_data = (char *)pj_pool_alloc(tdata->pool, sdp_len + 1);
                if (new_data) {
                    pj_memcpy(new_data, sdp_buf, sdp_len);
                    new_data[sdp_len] = '\0';
                    tdata->msg->body->data = new_data;
                    tdata->msg->body->len = sdp_len;
                }
            }
        }
    }
    return PJ_SUCCESS;
}

static pjsip_module mod_phase6_b2bua = {
    NULL, NULL,
    { (char *)"mod-phase6-b2bua", 16 },
    -1,
    PJSIP_MOD_PRIORITY_APPLICATION,
    NULL, NULL, NULL, NULL,
    &on_rx_request_local,
    NULL,
    &on_tx_msg_rewrite,
    &on_tx_msg_rewrite,
    NULL
};

static void try_bridge(pjsua_call_id cid) {
    if (cid < 0 || cid >= MAX_CALLS) return;
    pjsua_call_id peer = g_peer[cid];
    if (peer == PJSUA_INVALID_ID) return;

    pjsua_call_info ci, pci;
    if (pjsua_call_get_info(cid, &ci) != PJ_SUCCESS) return;
    if (pjsua_call_get_info(peer, &pci) != PJ_SUCCESS) return;

    if (ci.media_cnt > 0 && pci.media_cnt > 0 &&
        ci.media[0].status == PJSUA_CALL_MEDIA_ACTIVE &&
        pci.media[0].status == PJSUA_CALL_MEDIA_ACTIVE) {
        pjsua_conf_port_id sa = ci.media[0].stream.aud.conf_slot;
        pjsua_conf_port_id sb = pci.media[0].stream.aud.conf_slot;
        if (sa != PJSUA_INVALID_ID && sb != PJSUA_INVALID_ID && sa != sb) {
            pjsua_conf_disconnect(0, sa);
            pjsua_conf_disconnect(sa, 0);
            pjsua_conf_disconnect(0, sb);
            pjsua_conf_disconnect(sb, 0);

            pjsua_conf_port_info info;
            int connected = 0;
            if (pjsua_conf_get_port_info(sa, &info) == PJ_SUCCESS) {
                for (unsigned i = 0; i < info.listener_cnt; ++i) {
                    if (info.listeners[i] == sb) { connected = 1; break; }
                }
            }
            if (!connected) {
                pjsua_conf_connect(sa, sb);
                pjsua_conf_connect(sb, sa);
                PJ_LOG(3, (THIS_FILE, "Media bridged: slot %d <-> slot %d", sa, sb));
            }
        }
    }
}

static void on_call_media_state(pjsua_call_id cid) {
    try_bridge(cid);
}

static void on_call_state(pjsua_call_id cid, pjsip_event *e) {
    (void)e;
    if (cid < 0 || cid >= MAX_CALLS) return;
    pjsua_call_info ci;
    if (pjsua_call_get_info(cid, &ci) != PJ_SUCCESS) return;

    pjsua_call_id peer = g_peer[cid];
    if (ci.state == PJSIP_INV_STATE_DISCONNECTED) {
        if (peer != PJSUA_INVALID_ID) {
            g_peer[cid] = PJSUA_INVALID_ID;
            g_peer[peer] = PJSUA_INVALID_ID;
            pjsua_call_info pci;
            if (pjsua_call_get_info(peer, &pci) == PJ_SUCCESS && pci.state < PJSIP_INV_STATE_DISCONNECTED) {
                pjsua_call_hangup(peer, 0, NULL, NULL);
            }
        }
    } else if (ci.state == PJSIP_INV_STATE_EARLY && peer != PJSUA_INVALID_ID) {
        pjsua_call_info pci;
        if (pjsua_call_get_info(peer, &pci) == PJ_SUCCESS && pci.state < PJSIP_INV_STATE_EARLY) {
            int code = (ci.last_status == 183) ? 183 : 180;
            pjsua_call_answer(peer, (g_early_answer && code == 183) ? 200 : code, NULL, NULL);
        }
        try_bridge(cid);
    } else if (ci.state == PJSIP_INV_STATE_CONFIRMED && peer != PJSUA_INVALID_ID) {
        pjsua_call_info pci;
        if (pjsua_call_get_info(peer, &pci) == PJ_SUCCESS && pci.state < PJSIP_INV_STATE_CONFIRMED) {
            pjsua_call_answer(peer, 200, NULL, NULL);
        }
        try_bridge(cid);
    }
}

static void on_dtmf_digit(pjsua_call_id cid, int digit) {
    if (cid < 0 || cid >= MAX_CALLS) return;
    pjsua_call_id peer = g_peer[cid];
    if (peer == PJSUA_INVALID_ID) return;
    char d[2] = { (char)digit, '\0' };
    pj_str_t ds = pj_str(d);
    PJ_LOG(3, (THIS_FILE, "Relaying RFC2833 DTMF '%c' from call %d -> %d", digit, cid, peer));
    pjsua_call_dial_dtmf(peer, &ds);
}

static void on_reg_state(pjsua_acc_id acc_id) {
    pjsua_acc_info ai;
    pjsua_acc_get_info(acc_id, &ai);
    PJ_LOG(3, (THIS_FILE, "Account %d registration status: %d (%.*s)",
               acc_id, ai.status, (int)ai.status_text.slen, ai.status_text.ptr));
}

static void on_incoming_call(pjsua_acc_id acc_id, pjsua_call_id cid, pjsip_rx_data *rdata) {
    pjsua_call_info ci;
    pjsua_call_get_info(cid, &ci);

    if (acc_id == g_jio_acc) {
        char caller[128];
        extract_user_part(&ci.remote_info, caller, sizeof(caller));

        char dest[256];
        if (g_dest_to_local[0]) {
            snprintf(dest, sizeof(dest), "%s", g_dest_to_local);
        } else if (g_registered_contact[0]) {
            if (g_registered_contact[0] == '<') {
                snprintf(dest, sizeof(dest), "%s", g_registered_contact);
            } else {
                snprintf(dest, sizeof(dest), "<%.*s>", (int)sizeof(dest) - 3, g_registered_contact);
            }
        } else {
            pjsua_call_answer(cid, 480, NULL, NULL);
            return;
        }

        pjsua_call_answer(cid, 180, NULL, NULL);
        pjsua_call_setting opt;
        pjsua_call_setting_default(&opt);
        opt.aud_cnt = 1;
        opt.vid_cnt = 0;

        pjsua_msg_data msg_data;
        pjsua_msg_data_init(&msg_data);
        pj_pool_t *pool = pjsua_pool_create("cid_hdr", 512, 512);
        if (pool && caller[0]) {
            pj_str_t h_x = pj_str((char *)"X-Jio-Caller");
            pj_str_t v_x = pj_str(caller);
            pj_list_insert_before(&msg_data.hdr_list, pjsip_generic_string_hdr_create(pool, &h_x, &v_x));

            char pai_buf[256], rpid_buf[320];
            snprintf(pai_buf, sizeof(pai_buf), "\"%s\" <sip:%s@%s>", caller, caller, g_bind_ip);
            snprintf(rpid_buf, sizeof(rpid_buf), "\"%s\" <sip:%s@%s>;party=calling;privacy=off;screen=yes", caller, caller, g_bind_ip);
            pj_str_t h_pai = pj_str((char *)"P-Asserted-Identity");
            pj_str_t v_pai = pj_str(pai_buf);
            pj_list_insert_before(&msg_data.hdr_list, pjsip_generic_string_hdr_create(pool, &h_pai, &v_pai));
            pj_str_t h_rpid = pj_str((char *)"Remote-Party-ID");
            pj_str_t v_rpid = pj_str(rpid_buf);
            pj_list_insert_before(&msg_data.hdr_list, pjsip_generic_string_hdr_create(pool, &h_rpid, &v_rpid));
        }

        pj_str_t dial_uri = pj_str(dest);
        pjsua_call_id out_id = PJSUA_INVALID_ID;
        pj_status_t st = pjsua_call_make_call(g_loc_acc, &dial_uri, &opt, NULL, &msg_data, &out_id);
        if (pool) pj_pool_release(pool);
        if (st != PJ_SUCCESS) {
            pjsua_call_hangup(cid, 486, NULL, NULL);
            return;
        }
        g_peer[cid] = out_id;
        g_peer[out_id] = cid;
        return;
    }

    if (!is_allowed_local_src(rdata)) {
        pjsua_call_answer(cid, 403, NULL, NULL);
        return;
    }

    pjsua_acc_info up_ai;
    pjsua_acc_get_info(g_jio_acc, &up_ai);
    if (up_ai.status != 200) {
        pjsua_call_answer(cid, 503, NULL, NULL);
        return;
    }

    char user[128];
    extract_user_part(&ci.local_info, user, sizeof(user));
    char norm[140];
    if (strlen(user) == 11 && user[0] == '0') {
        snprintf(norm, sizeof(norm), "+91%s", user + 1);
    } else if (strlen(user) == 10 && user[0] >= '6' && user[0] <= '9') {
        snprintf(norm, sizeof(norm), "+91%s", user);
    } else {
        snprintf(norm, sizeof(norm), "%s", user);
    }

    char dest[384];
    const char *tmpl = g_dest_to_upstream_tmpl[0] ? g_dest_to_upstream_tmpl : "sip:{user}@%s;transport=tls";
    char *u_pos = strstr((char *)tmpl, "{user}");
    if (u_pos) {
        size_t pre = (size_t)(u_pos - tmpl);
        snprintf(dest, sizeof(dest), "<%.*s%s%s>", (int)pre, tmpl, norm, u_pos + 6);
    } else {
        snprintf(dest, sizeof(dest), "<sip:%s@%s;transport=tls>", norm, g_realm);
    }

    pjsua_call_answer(cid, 180, NULL, NULL);
    pjsua_call_setting opt;
    pjsua_call_setting_default(&opt);
    opt.aud_cnt = 1;
    opt.vid_cnt = 0;

    pj_str_t dial_uri = pj_str(dest);
    pjsua_call_id out_id = PJSUA_INVALID_ID;
    if (pjsua_call_make_call(g_jio_acc, &dial_uri, &opt, NULL, NULL, &out_id) != PJ_SUCCESS) {
        pjsua_call_hangup(cid, 500, NULL, NULL);
        return;
    }
    g_peer[cid] = out_id;
    g_peer[out_id] = cid;
}

static void set_codecs(int wideband) {
    pj_str_t amrwb = pj_str((char *)"AMR-WB");
    pj_str_t amr   = pj_str((char *)"AMR");
    pj_str_t pcmu  = pj_str((char *)"PCMU");
    pj_str_t pcma  = pj_str((char *)"PCMA");
    pj_str_t g722  = pj_str((char *)"G722/");

    pjsua_codec_info c[64];
    unsigned n = PJ_ARRAY_SIZE(c);
    if (pjsua_enum_codecs(c, &n) != PJ_SUCCESS) return;

    for (unsigned i = 0; i < n; ++i) {
        if (pj_strstr(&c[i].codec_id, &amrwb))
            pjsua_codec_set_priority(&c[i].codec_id, 255);
        else if (pj_strstr(&c[i].codec_id, &amr))
            pjsua_codec_set_priority(&c[i].codec_id, 254);
        else if (pj_strstr(&c[i].codec_id, &pcmu))
            pjsua_codec_set_priority(&c[i].codec_id, 253);
        else if (pj_strstr(&c[i].codec_id, &pcma))
            pjsua_codec_set_priority(&c[i].codec_id, 252);
        else if (pj_strstr(&c[i].codec_id, &g722))
            pjsua_codec_set_priority(&c[i].codec_id, wideband ? 251 : 0);
        else
            pjsua_codec_set_priority(&c[i].codec_id, 0);

        pjmedia_codec_param param;
        if (pjsua_codec_get_param(&c[i].codec_id, &param) == PJ_SUCCESS) {
            if (param.info.frm_ptime != 0 && 20 % param.info.frm_ptime == 0) {
                param.setting.frm_per_pkt = 20 / param.info.frm_ptime;
            }
            if (pj_strstr(&c[i].codec_id, &amr)) {
                param.setting.dec_fmtp.cnt = 2;
                param.setting.dec_fmtp.param[0].name = pj_str((char *)"octet-align");
                param.setting.dec_fmtp.param[0].val  = pj_str((char *)"1");
                param.setting.dec_fmtp.param[1].name = pj_str((char *)"mode-set");
                param.setting.dec_fmtp.param[1].val  = pj_strstr(&c[i].codec_id, &amrwb)
                    ? pj_str((char *)"0,1,2,3,4,5,6,7,8")
                    : pj_str((char *)"0,1,2,3,4,5,6,7");
            }
            param.setting.vad = 0;
            param.setting.cng = 0;
            param.setting.plc = 1;
            pjsua_codec_set_param(&c[i].codec_id, &param);
        }
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
#ifdef _WIN32
    timeBeginPeriod(1);
#endif

    for (int i = 0; i < MAX_CALLS; ++i) g_peer[i] = PJSUA_INVALID_ID;

    g_local_registrar = atoi(env_or("LOCAL_REGISTRAR", "1"));
    g_early_answer = atoi(env_or("EARLY_ANSWER", "0"));
    snprintf(g_bind_ip, sizeof(g_bind_ip), "%s", env_or("BIND_IP", "127.0.0.1"));
    snprintf(g_local_allow_ip, sizeof(g_local_allow_ip), "%s", env_or("LOCAL_ALLOW_IP", ""));
    snprintf(g_asterisk_ip, sizeof(g_asterisk_ip), "%s", env_or("ASTERISK_IP", ""));
    g_local_auth_disabled = atoi(env_or("LOCAL_AUTH_DISABLE", "0")) != 0;
    snprintf(g_local_auth_user, sizeof(g_local_auth_user), "%s", env_or("LOCAL_AUTH_USER", ""));
    int loc_pass_ok = load_secret("LOCAL_AUTH_PASS_FILE", "local_auth_pass", "LOCAL_AUTH_PASS", g_local_auth_pass, sizeof(g_local_auth_pass));
    if (!g_local_auth_disabled && (!g_local_auth_user[0] || !loc_pass_ok)) {
        fprintf(stderr, "FATAL: Local Digest auth requires LOCAL_AUTH_USER and non-empty LOCAL_AUTH_PASS_FILE/LOCAL_AUTH_PASS (or set LOCAL_AUTH_DISABLE=1 explicitly)\n");
        secure_wipe(g_local_auth_pass, sizeof(g_local_auth_pass));
        return 1;
    }
    snprintf(g_local_nonce, sizeof(g_local_nonce), "jio%lx", (unsigned long)time(NULL));
    snprintf(g_dest_to_local, sizeof(g_dest_to_local), "%s", env_or("DEST_TO_LOCAL", ""));
    snprintf(g_dest_to_upstream_tmpl, sizeof(g_dest_to_upstream_tmpl), "%s", env_or("DEST_TO_UPSTREAM_TMPL", ""));
    snprintf(g_realm, sizeof(g_realm), "%s", env_or("SIP_REALM", "mh.wln.ims.jio.com"));

    if (pjsua_create() != PJ_SUCCESS) return 1;

    int wideband = atoi(env_or("ENABLE_WIDEBAND", "1"));

    pjsua_config cfg;
    pjsua_logging_config log_cfg;
    pjsua_media_config media_cfg;

    pjsua_config_default(&cfg);
    cfg.max_calls = MAX_CALLS;
    cfg.cb.on_incoming_call = &on_incoming_call;
    cfg.cb.on_call_state = &on_call_state;
    cfg.cb.on_call_media_state = &on_call_media_state;
    cfg.cb.on_dtmf_digit = &on_dtmf_digit;
    cfg.cb.on_reg_state = &on_reg_state;

    static char ua_buf[128];
    snprintf(ua_buf, sizeof(ua_buf), "%s", env_or("USER_AGENT", "JUICEJFV-1.3.32"));
    cfg.user_agent = pj_str(ua_buf);

    pjsua_logging_config_default(&log_cfg);
    log_cfg.level = atoi(env_or("LOG_LEVEL", "3"));
    if (log_cfg.level > 3) log_cfg.level = 3;
    log_cfg.console_level = log_cfg.level;

    pjsua_media_config_default(&media_cfg);
    media_cfg.clock_rate = wideband ? 16000 : 8000;
    media_cfg.snd_clock_rate = media_cfg.clock_rate;
    media_cfg.audio_frame_ptime = 20;
    media_cfg.ptime = 20;
    media_cfg.no_vad = PJ_TRUE;
    media_cfg.ec_tail_len = 0;
    media_cfg.jb_max = atoi(env_or("JB_MAX_MS", "400"));
    media_cfg.jb_init = atoi(env_or("JB_INIT_MS", "80"));
    media_cfg.jb_min_pre = atoi(env_or("JB_MIN_PRE_MS", "40"));
    media_cfg.jb_max_pre = atoi(env_or("JB_MAX_PRE_MS", "160"));

    if (pjsua_init(&cfg, &log_cfg, &media_cfg) != PJ_SUCCESS) {
        pjsua_destroy();
        return 1;
    }

    unsigned rtp_port = (unsigned)atoi(env_or("RTP_PORT", "4000"));

    pjsua_transport_config udp_cfg;
    pjsua_transport_config_default(&udp_cfg);
    udp_cfg.port = (unsigned)atoi(env_or("LOCAL_PORT", "5061"));
    udp_cfg.bound_addr = pj_str(g_bind_ip);
    udp_cfg.public_addr = pj_str(g_bind_ip);
    if (pjsua_transport_create(PJSIP_TRANSPORT_UDP, &udp_cfg, &g_udp_tid) != PJ_SUCCESS) {
        pjsua_destroy();
        return 1;
    }

    pjsua_transport_config tls_cfg;
    pjsua_transport_config_default(&tls_cfg);
    tls_cfg.port = 0;
    tls_cfg.bound_addr = pj_str(g_bind_ip);
    static char tls_ca_buf[512];
    snprintf(tls_ca_buf, sizeof(tls_ca_buf), "%s",
             env_or("TLS_CA_FILE", "/etc/ssl/certs/ca-certificates.crt"));
    tls_cfg.tls_setting.verify_server = atoi(env_or("TLS_VERIFY", "1")) ? PJ_TRUE : PJ_FALSE;
    if (tls_cfg.tls_setting.verify_server) {
        FILE *ca_fp = fopen(tls_ca_buf, "rb");
        if (!ca_fp) {
            PJ_LOG(1, (THIS_FILE, "FATAL: TLS_VERIFY=1 but CA file '%s' is missing or unreadable", tls_ca_buf));
            pjsua_destroy();
            return 1;
        }
        fclose(ca_fp);
        tls_cfg.tls_setting.ca_list_file = pj_str(tls_ca_buf);
    }
    if (pjsua_transport_create(PJSIP_TRANSPORT_TLS, &tls_cfg, &g_tls_tid) != PJ_SUCCESS) {
        pjsua_destroy();
        return 1;
    }

    if (pjsua_start() != PJ_SUCCESS) {
        pjsua_destroy();
        return 1;
    }

    pjsip_endpt_register_module(pjsua_get_pjsip_endpt(), &mod_phase6_b2bua);
    pjsua_set_null_snd_dev();
    set_codecs(wideband);

    char loc_id_buf[128];
    snprintf(loc_id_buf, sizeof(loc_id_buf), "sip:b2bua@%s", g_bind_ip);
    pjsua_acc_config loc_cfg;
    pjsua_acc_config_default(&loc_cfg);
    loc_cfg.id = pj_str(loc_id_buf);
    loc_cfg.register_on_acc_add = PJ_FALSE;
    loc_cfg.transport_id = g_udp_tid;
    loc_cfg.rtp_cfg.port = rtp_port;
    loc_cfg.rtp_cfg.port_range = 50;
    loc_cfg.rtp_cfg.bound_addr = pj_str(g_bind_ip);
    loc_cfg.rtp_cfg.public_addr = pj_str(g_bind_ip);
    if (pjsua_acc_add(&loc_cfg, PJ_TRUE, &g_loc_acc) != PJ_SUCCESS) {
        pjsua_destroy();
        return 1;
    }

    char pass_buf[256];
    load_secret("SIP_PASSWORD_FILE", "sip_password", "SIP_PASSWORD", pass_buf, sizeof(pass_buf));

    static char pub_buf[256], reg_buf[256], proxy_buf[256], user_buf[256], inst_buf[128];
    snprintf(pub_buf, sizeof(pub_buf), "<%s>", env_or("PUBLIC_ID", "sip:+910000000000@mh.wln.ims.jio.com"));
    snprintf(reg_buf, sizeof(reg_buf), "%s", env_or("UP_REG_URI", "sip:mh.wln.ims.jio.com;transport=tls"));
    snprintf(proxy_buf, sizeof(proxy_buf), "%s", env_or("UP_PROXY", "sip:127.0.0.1:15068;transport=tls;lr"));
    snprintf(user_buf, sizeof(user_buf), "%s", env_or("SIP_AUTH_USER", "910000000000@mh.wln.ims.jio.com"));
    snprintf(inst_buf, sizeof(inst_buf), "<%s>", env_or("UUID", "00000000-0000-1000-8000-00001AE07D9A"));
    snprintf(g_instance_quoted, sizeof(g_instance_quoted), "\"%.*s\"", (int)sizeof(g_instance_quoted) - 3, inst_buf);

    pjsua_acc_config up_cfg;
    pjsua_acc_config_default(&up_cfg);
    up_cfg.id = pj_str(pub_buf);
    up_cfg.reg_uri = pj_str(reg_buf);
    up_cfg.transport_id = g_tls_tid;
    up_cfg.register_on_acc_add = PJ_TRUE;
    up_cfg.reg_timeout = (unsigned)atoi(env_or("UP_REG_EXPIRES", "3600"));
    up_cfg.proxy[0] = pj_str(proxy_buf);
    up_cfg.proxy_cnt = 1;
    up_cfg.use_rfc5626 = PJ_TRUE;
    up_cfg.rfc5626_instance_id = pj_str(inst_buf);
    up_cfg.rfc5626_reg_id = pj_str((char *)"1");
    up_cfg.ka_interval = (unsigned)atoi(env_or("KEEPALIVE", "15"));
    up_cfg.rtp_cfg.port = rtp_port;
    up_cfg.rtp_cfg.port_range = 50;
    up_cfg.rtp_cfg.bound_addr = pj_str(g_bind_ip);
    up_cfg.rtp_cfg.public_addr = pj_str(g_bind_ip);
    up_cfg.cred_count = 1;
    up_cfg.cred_info[0].realm = pj_str((char *)"*");
    up_cfg.cred_info[0].scheme = pj_str((char *)"digest");
    up_cfg.cred_info[0].username = pj_str(user_buf);
    up_cfg.cred_info[0].data_type = PJSIP_CRED_DATA_PLAIN_PASSWD;
    up_cfg.cred_info[0].data = pj_str(pass_buf);

    pj_status_t acc_st = pjsua_acc_add(&up_cfg, PJ_TRUE, &g_jio_acc);
    secure_wipe(pass_buf, sizeof(pass_buf));
    if (acc_st != PJ_SUCCESS) {
        pjsua_destroy();
        return 1;
    }

    while (g_running) {
        pjsua_handle_events(100);
    }

    secure_wipe(g_local_auth_pass, sizeof(g_local_auth_pass));
    pjsua_destroy();
#ifdef _WIN32
    timeEndPeriod(1);
#endif
    return 0;
}
