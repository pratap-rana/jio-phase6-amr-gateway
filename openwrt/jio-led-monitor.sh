#!/bin/sh

RED="/sys/class/leds/red:status"
GREEN="/sys/class/leds/green:status"
BLUE="/sys/class/leds/blue:status"

set_led() {
    case "$1" in
        call)
            echo none > "$RED/trigger"; echo 0 > "$RED/brightness"
            echo none > "$GREEN/trigger"; echo 0 > "$GREEN/brightness"
            echo timer > "$BLUE/trigger"
            echo 250 > "$BLUE/delay_on" 2>/dev/null || true
            echo 250 > "$BLUE/delay_off" 2>/dev/null || true
            ;;
        standby)
            echo none > "$RED/trigger"; echo 0 > "$RED/brightness"
            echo none > "$BLUE/trigger"; echo 0 > "$BLUE/brightness"
            echo none > "$GREEN/trigger"; echo 1 > "$GREEN/brightness"
            ;;
        down)
            echo none > "$GREEN/trigger"; echo 0 > "$GREEN/brightness"
            echo none > "$BLUE/trigger"; echo 0 > "$BLUE/brightness"
            echo none > "$RED/trigger"; echo 1 > "$RED/brightness"
            ;;
    esac
}

LAST=""
while true; do
    LAN_UP=0
    for p in lan1 lan2 lan3 lan4; do
        if [ "$(cat /sys/class/net/$p/carrier 2>/dev/null)" = "1" ]; then
            LAN_UP=1
            break
        fi
    done

    B2BUA_UP=0
    pidof jio_phase6_b2bua >/dev/null 2>&1 && B2BUA_UP=1

    if [ "$LAN_UP" -eq 0 ] || [ "$B2BUA_UP" -eq 0 ]; then
        MODE="down"
    elif grep -qE ':[0-9A-Fa-f]*0FA[0-9A-F] |:[0-9A-Fa-f]*0FB[0-9A-F] |:[0-9A-Fa-f]*0FC[0-9A-F] |:[0-9A-Fa-f]*0FD[0-2] ' /proc/net/udp 2>/dev/null; then
        MODE="call"
    else
        MODE="standby"
    fi

    if [ "$MODE" != "$LAST" ] || [ "$MODE" = "standby" -a "$(cat $RED/brightness)" = "1" ]; then
        logger -t jio-led "MODE=$MODE LAN_UP=$LAN_UP B2BUA_UP=$B2BUA_UP"
        set_led "$MODE"
        LAST="$MODE"
    fi
    sleep 1
done
