#!/bin/sh
set -eu

test "$(id -u)" -eq 0 || { echo 'Run the installer as root.' >&2; exit 1; }
test "$(uname -s)" = Linux || { echo 'This package requires Linux.' >&2; exit 1; }
test "$#" -eq 1 || { echo 'Pass the AuditLedger server IP address.' >&2; exit 1; }
address=$(python3 -c 'import ipaddress, sys; print(ipaddress.ip_address(sys.argv[1]))' "$1")
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
test -f "$source_dir/agent.json" || { echo 'Copy agent.json from the private Linux enrollment package for this computer.' >&2; exit 1; }
python3 - "$source_dir/agent.json" <<'PY'
import json
import re
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        profile = json.load(stream)
    identity = re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", profile.get("id", ""))
    credential = re.fullmatch(r"[A-Za-z0-9_-]{43}", profile.get("credential", ""))
    if profile.get("platform") != "linux" or not identity or not credential:
        raise ValueError
except (AttributeError, OSError, TypeError, ValueError):
    sys.exit("This file is not a valid Linux agent enrollment profile.")
PY
service=/etc/systemd/system/auditledger-agent.service
app=/opt/auditledger-agent
state=/etc/auditledger-agent
test -d /run/systemd/system || { echo 'Start systemd before installing the agent.' >&2; exit 1; }
if [ -e "$app" ] || [ -e "$state" ] || [ -e "$service" ]; then
    echo 'An AuditLedger agent already exists.' >&2
    exit 1
fi
command -v systemctl >/dev/null
python=$(command -v python3)
app_created= state_created= service_created=
rollback() {
    if [ -n "$service_created" ]; then
        systemctl disable --now auditledger-agent.service >/dev/null 2>&1 || true
        rm -f -- "$service"
        systemctl daemon-reload || true
    fi
    if [ -n "$state_created" ]; then rm -f -- "$state/agent.json" "$state/ca.pem"; rmdir -- "$state"; fi
    if [ -n "$app_created" ]; then rm -f -- "$app/endpoint_agent_linux.py" "$app/linux_inventory.sh"; rmdir -- "$app"; fi
}
trap 'rollback' EXIT
mkdir -m 0755 -- "$app"
app_created=yes
mkdir -m 0700 -- "$state"
state_created=yes
install -m 0644 -- "$source_dir/endpoint_agent_linux.py" "$source_dir/linux_inventory.sh" "$app"
install -m 0600 -- "$source_dir/agent.json" "$state/agent.json"
credentials='LoadCredential=agent.json:/etc/auditledger-agent/agent.json'
if [ -f "$source_dir/ca.pem" ]; then
    install -m 0600 -- "$source_dir/ca.pem" "$state/ca.pem"
    credentials="${credentials}
LoadCredential=ca.pem:/etc/auditledger-agent/ca.pem"
fi
service_created=yes
cat >"$service" <<EOF
[Unit]
Description=AuditLedger inventory agent
Wants=network-online.target
After=network-online.target

[Service]
DynamicUser=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
$credentials
ExecStart=$python $app/endpoint_agent_linux.py $address --state %d
Restart=on-failure
RestartSec=8

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 -- "$service"
systemctl daemon-reload
systemctl enable --now auditledger-agent.service
trap - EXIT
