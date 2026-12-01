# Runs ON the Shirudo test target: install Elastic Agent and enroll it into the lab policy (Elastic Defend, data collection only).
# The enrollment token is read from a private file in the shared checkout and never echoed. The URL is the cluster's public Fleet server.
set -e
df -h / | tail -1 | awk '{print "disk free on /:", $4}'
mkdir -p /root/agent && cd /root/agent
[ -d elastic-agent-9.5.7-linux-arm64 ] || tar xzf /workspace/shirudo/build/elastic-agent-9.5.7-linux-arm64.tar.gz
cd elastic-agent-9.5.7-linux-arm64
FLEET_URL="$(cat /workspace/shirudo/build/fleet.url)"
./elastic-agent install --non-interactive --force --url="$FLEET_URL" --enrollment-token="$(cat /workspace/shirudo/build/enroll.token)" 2>&1 | tail -8
