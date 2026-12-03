#!/bin/bash
# init-firewall.sh - restrict outbound traffic to api.anthropic.com only.
# Modelled on the Claude Code devcontainer firewall script. Must run as root
# (the image grants `sudo /usr/local/bin/init-firewall.sh` to the node user).
set -euo pipefail

ALLOWED_HOSTS="api.anthropic.com"

# Flush everything and start from a clean slate
iptables -F
iptables -X
iptables -t nat -F
iptables -t nat -X
iptables -t mangle -F
iptables -t mangle -X
ipset destroy allowed-domains 2>/dev/null || true

# DNS, localhost and already-established connections stay allowed
iptables -A OUTPUT -p udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp --dport 53 -j ACCEPT
iptables -A INPUT  -p udp --sport 53 -j ACCEPT
iptables -A INPUT  -p tcp --sport 53 -j ACCEPT
iptables -A INPUT  -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A INPUT  -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT

ipset create allowed-domains hash:net
for host in $ALLOWED_HOSTS; do
    ips=$(dig +short A "$host" | grep -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$' || true)
    if [ -z "$ips" ]; then
        echo "init-firewall: could not resolve $host" >&2
        exit 1
    fi
    for ip in $ips; do
        ipset add allowed-domains "$ip"
    done
    echo "init-firewall: $host -> $(echo $ips | tr '\n' ' ')"
done

# Default deny, then allow only the resolved addresses (TCP 443)
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT DROP
iptables -A OUTPUT -p tcp --dport 443 -m set --match-set allowed-domains dst -j ACCEPT
iptables -A OUTPUT -j REJECT --reject-with icmp-port-unreachable

# Self-check
if curl -s -m 5 https://example.com >/dev/null 2>&1; then
    echo "init-firewall: FAILED - example.com is reachable" >&2
    exit 1
fi
if ! curl -s -m 10 -o /dev/null -w '%{http_code}' https://api.anthropic.com/ | grep -qE '^[0-9]{3}$'; then
    echo "init-firewall: FAILED - api.anthropic.com is not reachable" >&2
    exit 1
fi
echo "init-firewall: OK (only $ALLOWED_HOSTS reachable)"
