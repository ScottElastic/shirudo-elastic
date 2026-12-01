#!/usr/bin/env python3
"""Plain TCP forwarder (stdlib): listen on 127.0.0.1:<port> in the Lima VM, forward to the Mac's collector at host.lima.internal.
The target reaches 10.0.2.2:<port> (QEMU user-net = Lima's loopback); TLS is end to end between the target and the collector,
so this hop sees only ciphertext.   python3 tcp_proxy.py 4318 192.168.5.2 4318
"""
import socket
import sys
import threading


def pump(a, b):
    try:
        while (d := a.recv(65536)):
            b.sendall(d)
    except OSError:
        pass
    finally:
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def main():
    lport, dhost, dport = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", lport))
    srv.listen(64)
    while True:
        c, _ = srv.accept()
        try:
            u = socket.create_connection((dhost, dport), timeout=5)
        except OSError:
            c.close()
            continue
        threading.Thread(target=pump, args=(c, u), daemon=True).start()
        threading.Thread(target=pump, args=(u, c), daemon=True).start()


if __name__ == "__main__":
    main()
