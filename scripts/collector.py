#!/usr/bin/env python3
"""Run the reference collector locally against the project cluster. Credentials are read in place (demolib) and handed to
the child process environment only; nothing is printed or written.

  collector.py start [--namespace test] [--listen 127.0.0.1:4318] [--tls <dir with server.crt and server.key>]
  collector.py stop | status | logs
"""
import argparse
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

import demolib as L

ROOT = Path(__file__).resolve().parent.parent
BIN = ROOT / "tools" / "bin" / "otelcol-contrib"
CFG = ROOT / "collector" / "shirudo-contrib.yaml"
import sys as _sys
_NAME = _sys.argv[_sys.argv.index("--name") + 1] if "--name" in _sys.argv else "main"
LOG = ROOT / "logs" / ("collector.log" if _NAME == "main" else f"collector-{_NAME}.log")
PID = ROOT / "logs" / ("collector.pid" if _NAME == "main" else f"collector-{_NAME}.pid")


def alive() -> int | None:
    try:
        pid = int(PID.read_text())
        os.kill(pid, 0)
        return pid
    except (OSError, ValueError):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["start", "stop", "status", "logs"])
    ap.add_argument("--namespace", default="default")
    ap.add_argument("--name", default="main", help="instance name: separate pid and log (e.g. a test collector next to the live one)")
    ap.add_argument("--listen", default="127.0.0.1:4318")
    ap.add_argument("--tls", help="directory holding server.crt and server.key: serve TLS 1.3")
    a = ap.parse_args()
    if a.cmd == "status":
        print("running pid", alive()) if alive() else print("stopped")
    elif a.cmd == "logs":
        print(LOG.read_text()[-4000:] if LOG.exists() else "(no log)")
    elif a.cmd == "stop":
        pid = alive()
        if pid:
            os.kill(pid, signal.SIGTERM)
            print("stopped", pid)
        PID.unlink(missing_ok=True)
    else:
        if alive():
            sys.exit("already running")
        L._require()
        env = dict(os.environ, ELASTICSEARCH_URL=L.ES, ELASTICSEARCH_API_KEY=L.API_KEY, OTLP_ENDPOINT=a.listen,
                   SHIRUDO_NAMESPACE=a.namespace)
        cfgs = [f"--config={CFG}"]
        if a.tls:
            env.update(OTLP_TLS_CERT=str(Path(a.tls) / "server.crt"), OTLP_TLS_KEY=str(Path(a.tls) / "server.key"))
            cfgs.append(f"--config={ROOT / 'collector' / 'tls.yaml'}")
        chk = subprocess.run([str(BIN), "validate", *cfgs], env=env, capture_output=True, text=True)
        if chk.returncode:
            sys.exit("config invalid:\n" + chk.stderr[-1500:])
        LOG.parent.mkdir(exist_ok=True)
        p = subprocess.Popen([str(BIN), *cfgs], env=env, stdout=open(LOG, "w"), stderr=subprocess.STDOUT,
                             start_new_session=True)
        PID.write_text(str(p.pid))
        ready = False
        for _ in range(30):                     # wait for the collector's own verdict, not just a living process
            time.sleep(0.5)
            txt = LOG.read_text() if LOG.exists() else ""
            if "Everything is ready" in txt:
                ready = True
                break
            if p.poll() is not None or "Error:" in txt:
                break
        if not ready:
            PID.unlink(missing_ok=True)
            sys.exit("collector did not become ready:\n" + "\n".join(l[:240] for l in (LOG.read_text().splitlines() if LOG.exists() else [])[-4:]))
        print("started pid", p.pid, "| listen", a.listen, "| tls", bool(a.tls), "| namespace", a.namespace, "| alive:", alive() is not None)


if __name__ == "__main__":
    main()
