FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN dpkg --add-architecture arm64 && \
    apt-get update && \
    apt-get install -y --no-install-recommends \
      build-essential \
      gcc-aarch64-linux-gnu \
      g++-aarch64-linux-gnu \
      autoconf \
      automake \
      libtool \
      pkg-config \
      ca-certificates \
      file \
      python3 \
      openssl \
      libssl-dev \
      libssl-dev:arm64 \
      libvo-amrwbenc-dev \
      libvo-amrwbenc-dev:arm64 && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /work
