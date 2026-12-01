# Session View

**What you need:** the `process` data stream, fed by the `kernel-obs-lineage` upatch on your Shirudo targets. Stock `kernel-obs` has no process tree, which is why this project forks it.

## Getting it onto a target

`upatches/kernel-obs-lineage/` is a fork of Shirudo's `kernel-obs` (upstream commit `4973f9b`, see `NOTICE`). It adds one table, `proc`, and its decoder (`obs_proc.bpf.c`, `decoders/proc.lua`);
the rest is `kernel-obs` as shipped, minus its `userns-unshare-counter`. Like every Shirudo upatch it is built, **signed with your keys** and loaded under your control; this repository does not ship a
signed binary, and Shirudo will refuse an unsigned one.

```bash
# from a checkout of the Shirudo source (see development.md: `shirudo-src/`), inside the operator VM that has Shirudo's build tools
cd scripts
./build_lineage.sh --keys <your-operator-keys-dir>      # compile and sign; with no --keys it signs with a throwaway key for the test VM
./load_lineage.sh                                       # on the test VM: signed unload of the old payload, then load the new one
```

`build_pkg.sh <name>` and `load_pkg.sh <name>` do the same for any package under `upatches/` (`app-sandbox-audit` too). These scripts were written for the Lima-based test setup described in
[development.md](development.md); on a real fleet use your normal Shirudo package and config delivery process with the built package. After loading, point the target's export at your
collector ([connect-target.md](connect-target.md)) and `logs-shirudo.process-*` starts filling.

## How Session View reads it

Kibana's Session View reads any index whose events carry `process.entity_id`, the parent, `process.session_leader.*`,
`process.entry_leader.*` and `event.action` of `fork`, `exec` or `end`. The route takes the index as a parameter, so it is not tied to
Elastic Defend's streams. The `process` data stream carries exactly those fields.

The lineage comes from the new `proc` table of `kernel-obs-lineage`: one record per exec and per exit, from
`tp_btf/sched_process_exec` and `sched_process_exit`. For each exec it records the process, its parent, its session leader, its
group leader and its entry leader (each as pid + start time), the controlling terminal, credentials, the file named in the exec and
the first 127 bytes of argv.

**What is heuristic, said plainly.** The session and group leaders are found by walking up to 8 ancestors. The entry leader is
heuristic: it starts at the session leader and climbs through ordinary ancestors and through `sshd`/`login` parents, stopping below a
pid 1 child, and an `sshd` whose own parent is pid 1 (the shared listener) is never an entry leader, so each ssh connection is its
own session. A process that daemonised has no session leader among its ancestors; the record says so
(`shirudo.process.session_unknown`). Processes that started before the upatch was loaded have no exec event, so sessions that began
earlier show an incomplete tree.
