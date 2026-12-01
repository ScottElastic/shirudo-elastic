# Runs ON the target: what Shirudo and Elastic Defend each say, side by side (compact).
echo "== shirudo: verdict and refusal counters"
shirudo-runtime status 2>&1 | sed -n '/^Status:/p;/Tamper attempts/,/^$/p;/Integrity attempts/,/^$/p' | head -16
echo; echo "== elastic-agent"
/opt/Elastic/Agent/elastic-agent status 2>&1 | head -24
echo; echo "== endpoint sensor: how it collects events (look for bpf / kprobe / fallback)"
for f in $(ls -t /opt/Elastic/Endpoint/state/log/endpoint-*.log 2>/dev/null | head -1); do
  grep -a -i -E "ebpf|bpf|kprobe|tracefs|fallback|probe.*(fail|load|attach)|kernel.*(support|version)|Operation not permitted|Permission denied|EACCES|EPERM" "$f" | cut -c1-230 | sort | uniq -c | sort -rn | head -14
done
