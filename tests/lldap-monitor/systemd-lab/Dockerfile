FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus docker.io docker-compose-v2 iptables ca-certificates python3 curl openssl jq sudo procps iproute2 shellcheck \
 && rm -rf /var/lib/apt/lists/* && systemctl enable docker >/dev/null 2>&1 || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
