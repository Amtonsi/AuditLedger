#!/bin/sh
set -eu

test "$(id -u)" -eq 0 || { echo 'Run the installer as root.' >&2; exit 1; }
test "$(uname -s)" = Linux || { echo 'This package requires Linux.' >&2; exit 1; }
test "$#" -eq 1 || { echo 'Pass the AuditLedger server IP address.' >&2; exit 1; }
source_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
native=$source_dir/auditledger-linux-agent
test -x "$native" || { echo 'The native Linux agent is missing or not executable.' >&2; exit 1; }
test -f "$source_dir/agent.json" || { echo 'Copy agent.json from the private Linux enrollment package for this computer.' >&2; exit 1; }
"$native" check-config "$1" --state "$source_dir"
address=$1
service=/etc/systemd/system/auditledger-agent.service
service_tmp=/etc/systemd/system/.auditledger-agent.service.tmp
app=/opt/auditledger-agent
state=/etc/auditledger-agent
test -d /run/systemd/system || { echo 'Start systemd before installing the agent.' >&2; exit 1; }
if [ -e "$app" ] || [ -e "$state" ] || [ -e "$service" ]; then
    echo 'An AuditLedger agent already exists.' >&2
    exit 1
fi
command -v systemctl >/dev/null
app_created= state_created= service_created= service_enabled=
rollback() {
    rm -f -- "$service_tmp"
    if [ -n "$service_enabled" ]; then
        systemctl disable --now auditledger-agent.service >/dev/null 2>&1 || true
    fi
    if [ -n "$service_created" ]; then
        rm -f -- "$service"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if [ -n "$state_created" ]; then
        rm -f -- "$state/.agent.json.tmp" "$state/agent.json" "$state/.ca.pem.tmp" "$state/ca.pem"
        rmdir -- "$state"
    fi
    if [ -n "$app_created" ]; then
        rm -f -- "$app/.auditledger-linux-agent.tmp" "$app/auditledger-linux-agent" \
            "$app/.linux_inventory.sh.tmp" "$app/linux_inventory.sh"
        rmdir -- "$app"
    fi
}
trap 'rollback' EXIT
mkdir -m 0755 -- "$app"
app_created=yes
mkdir -m 0700 -- "$state"
state_created=yes
install -m 0755 -- "$native" "$app/.auditledger-linux-agent.tmp"
mv -- "$app/.auditledger-linux-agent.tmp" "$app/auditledger-linux-agent"
install -m 0644 -- "$source_dir/linux_inventory.sh" "$app/.linux_inventory.sh.tmp"
mv -- "$app/.linux_inventory.sh.tmp" "$app/linux_inventory.sh"
install -m 0600 -- "$source_dir/agent.json" "$state/.agent.json.tmp"
mv -- "$state/.agent.json.tmp" "$state/agent.json"
credentials='LoadCredential=agent.json:/etc/auditledger-agent/agent.json'
if [ -f "$source_dir/ca.pem" ]; then
    install -m 0600 -- "$source_dir/ca.pem" "$state/.ca.pem.tmp"
    mv -- "$state/.ca.pem.tmp" "$state/ca.pem"
    credentials="${credentials}
LoadCredential=ca.pem:/etc/auditledger-agent/ca.pem"
fi
cat >"$service_tmp" <<EOF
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
ExecStart=/opt/auditledger-agent/auditledger-linux-agent $address --state %d
Restart=on-failure
RestartSec=8

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 -- "$service_tmp"
mv -- "$service_tmp" "$service"
service_created=yes
systemctl daemon-reload
service_enabled=yes
systemctl enable --now auditledger-agent.service
trap - EXIT
