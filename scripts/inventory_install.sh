#!/usr/bin/env bash
# Install (or --remove) the lab inventory exporter on the target VM: /opt/shirudo-inventory/export.sh + a systemd timer (every 2 minutes).
#   inventory_install.sh            install and run once
#   inventory_install.sh --remove   take it off again
# Lab only. The host's signed config does not know about this timer.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
if [ "${1:-}" = "--remove" ]; then
  "$HERE/target.sh" 'systemctl disable --now shirudo-upatch-inventory.timer 2>&1 | tail -1; rm -f /etc/systemd/system/shirudo-upatch-inventory.service /etc/systemd/system/shirudo-upatch-inventory.timer; rm -rf /opt/shirudo-inventory; systemctl daemon-reload; echo removed'
  exit 0
fi
SCRIPT="$(cat "$HERE/inventory_export.sh")"
"$HERE/target.sh" "set -e
mkdir -p /opt/shirudo-inventory
cat > /opt/shirudo-inventory/export.sh <<'EXPORT_EOF'
$SCRIPT
EXPORT_EOF
chmod 755 /opt/shirudo-inventory/export.sh
cat > /etc/systemd/system/shirudo-upatch-inventory.service <<'UNIT_EOF'
[Unit]
Description=Post the loaded-upatch inventory to the Elastic collector (lab)
[Service]
Type=oneshot
ExecStart=/opt/shirudo-inventory/export.sh
UNIT_EOF
cat > /etc/systemd/system/shirudo-upatch-inventory.timer <<'UNIT_EOF'
[Unit]
Description=Loaded-upatch inventory every 2 minutes (lab)
[Timer]
OnBootSec=30
OnUnitActiveSec=120
AccuracySec=5
[Install]
WantedBy=timers.target
UNIT_EOF
systemctl daemon-reload
systemctl enable --now shirudo-upatch-inventory.timer 2>&1 | tail -1
systemctl start shirudo-upatch-inventory.service && echo 'ran once: ok'
systemctl list-timers shirudo-upatch-inventory.timer --no-pager | head -3"
