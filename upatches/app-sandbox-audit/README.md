# app-sandbox-audit

A fork of Shirudo's `app-sandbox` upatch (upstream commit `4973f9b941016c0088b98183a5384d54ab7ba37c`) that **records every refusal**. Stock `app-sandbox` returns `-EACCES` and emits nothing, so a blocked web shell leaves no trace. This
fork keeps the allow/deny decisions as they are and adds an audit call at each refusal point; the records are exported through a `deny` map and arrive in the `logs-shirudo.block-*` data stream, where
the rule *Sandbox blocked an operation* alerts on them. Part of the [Shirudo Elastic Security integration](../../README.md).

## What differs from upstream

Run `scripts/diff_upstream.sh` (or `-u`) with `shirudo-src/` at the commit above.

| | |
|---|---|
| Added | `audit.h` (the audit table and the `audit_exec`, `audit_net`, `audit_sock`, `audit_name` calls), `obs_common.h` and `obs_table.h` (the table plumbing, from `kernel-obs`), `decoders/deny.lua` |
| Renamed | `app-sandbox.bpf.c` is `app-sandbox-audit.bpf.c`: the same hooks, each now calling the audit function where it refuses |
| Changed | `Beefile` and `sandbox.toml` (the example policy differs from upstream's) |
| Left out | upstream's `README.md` and `demo/` |

What is recorded: the refused operation (exec, connect, sendmsg, socket creation, file create, rename, write), the sandbox names that applied, the process and the target (`shirudo.deny.target`).
Loopback connects are not refused by the policy and so are not recorded.

## Build, sign and load

As for any upatch: build and sign it with your keys (`scripts/build_pkg.sh app-sandbox-audit`, `scripts/load_pkg.sh app-sandbox-audit` in the lab). Load it **after** creating the paths the
policy labels: the load labels existing paths.

Licence: the upstream terms (SPDX `GPL-2.0 OR BSD-2-Clause`), see the repository `NOTICE`.
