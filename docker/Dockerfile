# llm-crypto-harness generation container
#   - Debian bookworm + gcc/make (build-essential), python3 (leak sensor)
#   - Claude Code pinned to CLAUDE_CODE_VERSION
#   - iptables/ipset for init-firewall.sh (needs --cap-add NET_ADMIN at run time)
# Runs as the unprivileged `node` user; the firewall script is the only sudo.
FROM node:20-bookworm-slim

ARG CLAUDE_CODE_VERSION=2.1.321
ENV CLAUDE_CODE_VERSION=${CLAUDE_CODE_VERSION}
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential make python3 \
        iptables ipset iproute2 dnsutils curl ca-certificates \
        sudo procps jq git binutils \
    && rm -rf /var/lib/apt/lists/*

RUN npm install -g @anthropic-ai/claude-code@${CLAUDE_CODE_VERSION} \
    && claude --version

COPY init-firewall.sh /usr/local/bin/init-firewall.sh
COPY run-session.sh   /usr/local/bin/run-session.sh
RUN chmod 755 /usr/local/bin/init-firewall.sh /usr/local/bin/run-session.sh \
    && echo "node ALL=(root) NOPASSWD: /usr/local/bin/init-firewall.sh" > /etc/sudoers.d/node-firewall \
    && chmod 0440 /etc/sudoers.d/node-firewall \
    && mkdir -p /work && chown node:node /work

# record toolchain versions for freeze.json
RUN gcc --version | head -1 > /etc/harness-gcc-version && cat /etc/harness-gcc-version

USER node
WORKDIR /work
ENV HOME=/home/node
