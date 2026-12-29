ARG BUILD_FROM=alpine:3.19
FROM ${BUILD_FROM}

# Install essential dependencies
RUN apk add --no-cache \
    bash \
    curl \
    jq \
    python3 \
    py3-pip \
    py3-requests \
    py3-websocket-client \
    py3-paho-mqtt \
    autossh \
    openssh-client \
    socat \
    iproute2 \
    net-tools \
    ca-certificates \
    wireguard-tools \
    iptables \
    openresolv

# Copy rootfs files
COPY rootfs /

# Set executable permissions
RUN chmod +x /usr/bin/entrypoint.sh /usr/bin/heartbeat.py /usr/bin/ingress_ui.py /usr/bin/auto_ip_manager.py /usr/bin/lan_relay.py /usr/bin/panic_alert_manager.py

ENTRYPOINT ["/usr/bin/entrypoint.sh"]
