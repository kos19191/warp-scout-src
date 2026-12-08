FROM debian:bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash wireguard-tools iproute2 iptables ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/wily-wg-entrypoint
RUN chmod 0755 /usr/local/bin/wily-wg-entrypoint \
    && mkdir -p /data /etc/wireguard \
    && chmod 0700 /data /etc/wireguard

VOLUME ["/data"]
EXPOSE 51820/udp
ENTRYPOINT ["/usr/local/bin/wily-wg-entrypoint"]
