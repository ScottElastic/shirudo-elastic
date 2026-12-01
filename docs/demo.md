# Demo script · Shirudo + Elastic Security

A presenter's script for showing the integration end to end (about 10 minutes plus an optional CVE segment). Space `shirudo` on an Elastic 9.6 deployment. Everything below runs from `scripts/` in this repository; `$REPO` is the repository root and `$KEYS` the operator keys directory that Shirudo's `make vm` prints. Without a Shirudo target, use the fallbacks at the end or [quickstart.md](quickstart.md).

## The story (about 10 minutes)

| # | Beat | Where | What to say |
|---|---|---|---|
| 1 | **Host trust** (1 min) | Dashboard *SHI — Host trust* | Shirudo is agentless: each host reports a TPM-quoted verdict, seven conditions and 43 guard-refusal counters. This is the fleet's own account of itself. |
| 2 | **An intruder's first minutes** (live) | `./target.sh "$(cat scenario_target.sh)"` | One command on the target: run from /tmp, probe the metadata service, a `/dev/tcp` shell, plant an `authorized_keys`, open a raw socket, try to load unsigned BPF. |
| 3 | **Session View** (3 min) | Security → Alerts → *Command line targets the cloud metadata service* → the terminal icon in the row | Alerts that carry process lineage open the whole session: how the user got in (`sshd-session`), the shell, every command, and the alert on the exact process. Entry, session and group leaders come from Shirudo itself. |
| 4 | **Blocks** (2 min) | Alert *Guard blocked a tamper attempt* | Shirudo *refused* it, and the alert names the guards: `LoadNotLoader+9 BpffsUmount+1 SealUnlink+1`. Counters are cumulative per boot, so the rule compares the last 5 minutes with the 25 before. |
| 5 | **A sandbox that holds** (2 min) | `./target.sh "$(cat scenario_sandbox.sh)"`, then alert *Sandbox blocked an operation* | A compromised web app tries a shell, a web shell, a script drop and a call home. `app-sandbox` refuses all of it and, unlike stock Shirudo, we can see it: `shirudo.deny.target` names each refusal. |
| 6 | **Activity** (1 min) | Dashboard *Shirudo — Activity* | Sessions, egress, privilege transitions, DNS, sensitive files, sandbox refusals, all ECS. |
| 7 | **Limits, said plainly** (1 min) | README "Capacity and limits" and "Elastic Defend next to Shirudo" | ~640 process events per 5 s per snapshot; telemetry is self-reported; the entry leader is a heuristic; Defend cannot run on a Shirudo host (it crash-loops, Shirudo stays `ok`, and the refusals show as the medium *BPF loads refused* alert). |

Cut list if short on time: 6, then 1.

## Optional segment: are we exposed to this CVE? (3–4 minutes)

Dashboard *Shirudo — CVE exposure*. Lead with the question an evaluator asks: *a known-exploited kernel CVE is in the news; are we at risk, and does Shirudo stop it?*

| # | Beat | Where | What to say |
|---|---|---|---|
| a | **The data, not the claim** | dashboard header + *Can the data be trusted* table | Advisories (NVD, CISA KEV, EPSS) joined with what each host reports. Nothing here says "safe". Every row says whether the host is reporting, whether its shield list verifies, and that it is self-reported until the TPM quote is checked. |
| b | **KEV worklist** | *Worklist: known-exploited CVEs that are not resolved* | CVE-2026-31431 is on CISA's list. `db1` has an affected kernel and no blocker: exposed. `lab2` has the blocker and the reproducer still got through: `shield_failing`. `edge1`'s shield sits on a host that reports tampering. |
| c | **Proof on a canary** (live, 20 s) | `python3 validate_cve.py --host shi3`, then *Reproducer runs on canary hosts* | The vendor's reproducer, run on the lab host: `BLOCKED`, because `af-alg-block` refuses the AF_ALG socket. Before the shield it printed `SAFE`: **this lab kernel was never vulnerable** (outside NVD's ranges), so what this proves is that the shield refuses the exploit's first step. Say that. |
| d | **What we cannot say** | rows `unknown` | PHP2Shell is KEV-listed too, but no host sends a software inventory, so it is `unknown`, or `impact_reduced` where the sandbox is loaded. A silent host and a drifted inventory are `unknown`, not clean. |

Simulated hosts are named `shirudo-sim-*`; say so. Start them with `./jobs.sh start --sim` (needs the test collector on 4319). The verdict logic itself is in `tests/exposure_test.py`.

Bring-up additions (once per target VM): `./inventory_install.sh` (exporter timer), then `./build_pkg.sh cve-2026-31431-af-alg-block --keys … && ./load_pkg.sh cve-2026-31431-af-alg-block`,
`python3 advisories.py --force`, `./jobs.sh start`. Reset: `python3 sim_fleet.py --clean` (or `verify.py cleanup --yes`, which knows these hosts). To show the unshielded state, unload the blocker.
Fallback: `docs/img/cve-1-dashboard.png`.

## Bring-up (T-60) — about 15 minutes, most of it the VM boot

```bash
# 0. the Lima operator VM and the forwarders into it (REPO is this repository's root)
REPO=$(cd .. && pwd)
limactl start shirudo-dev                                   # once; nested KVM does not work here, we use software emulation
limactl shell shirudo-dev -- bash -lc "cd $REPO/shirudo-src/build && for p in 4318 14319; do ss -ltn | grep -q \":\$p \" || (setsid nohup python3 tcp_proxy.py \$p 192.168.5.2 4318 >/tmp/p\$p.log 2>&1 </dev/null &); done"

# 1. the collector (TLS, live namespace)
python3 collector.py start --namespace default --listen 127.0.0.1:4318 --tls ../pki

# 2. the target VM (a NEW name each time: make vm refuses a name that has state)
cd ../shirudo-src && limactl shell shirudo-dev -- bash -lc "cd $REPO/shirudo-src; \
  TEST_VM_QEMU=\$PWD/build/qemu-tcg-wrap.sh make -C testing vm VM_NAME=shi3" > ../logs/vm-shi3.log 2>&1 &
export SHI_VM=shi3

# 3. when "VM ready" is in the log (3-6 min under emulation): trust OUR CA and load the lineage upatch
cd ../scripts
./target.sh 'cp /workspace/shirudo/build/shirudo-test-ca.pem /etc/shirudo/otel/ca.pem'
./build_lineage.sh --keys $KEYS     # only if the BPF or the decoder changed
./load_lineage.sh
./target.sh 'mkdir -p /opt/shirudo-victim; cp /bin/bash /opt/shirudo-victim/runner'   # BEFORE the next line: the load labels existing paths
./build_pkg.sh app-sandbox-audit --keys $KEYS && ./load_pkg.sh app-sandbox-audit

# 4. rules and dashboards come from the Fleet package; install/upgrade/enable them (idempotent)
python3 deploy.py package rules

# 5. check
python3 preflight.py
```

Why the odd steps: the test bundle's signed config names `https://10.0.2.2:14319` and trusts its own CA, so the forwarder listens on 14319 too
and our CA replaces `/etc/shirudo/otel/ca.pem`. Do not set `TEST_VM_QEMU` for `target.sh`: the running QEMU no longer carries the wrapper's path.

## Reset to demo-ready

```bash
python3 verify.py cleanup --yes        # closes the SIMULATION hosts' alerts, then deletes the sim/test streams (--all also closes real-host alerts)
python3 verify.py orphans              # must say 0: an open alert whose stream is gone cannot open Session View
python3 preflight.py                   # expect 13/13 (the open-alerts WARN is the simulation's; cleanup clears it)
```

## Fallbacks

- **No target VM:** `python3 collector.py start --name sim --namespace sim --listen 127.0.0.1:4319` then `python3 sim.py baseline; python3 sim.py fire block; python3 sim.py fire imds ...`
  (synthetic hosts through the same collector and pipelines). `replay.py` posts a full session including a process tree.
- **No Kibana:** `docs/img/real-3-session-view.png` is the real session; `docs/img/sv-3-session-view.png` the synthetic one.
- **Session View tab empty:** the alert's row action needs `process.entry_leader.*` on the alert; check with `python3 check_session_view.py`.

## Verified timings (this machine)

Target boot under emulation 3–6 min · scenario 1 s · first alert 1–2 min after the scenario (rules run every minute, exports every 5 s) ·
block rule needs 5+ minutes of baseline for the boot, by design.

## Status

Verified on a real target: ingest, Session View in the UI, guard-counter block alerts, sandbox-refusal alerts, packaged dashboards and rules. Not done: CVE-blocker
refusals, a multi-host run, TPM quote verification. Elastic Defend coexistence is measured (README). See README.
