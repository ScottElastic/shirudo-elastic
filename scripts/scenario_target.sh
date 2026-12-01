# Runs ON the Shirudo test target (as root, in a throwaway VM): an intruder's first minutes, plus things Shirudo's guards must refuse.
echo "== scenario start $(date +%T)"
mkdir -p /tmp/shirudo-demo/.ssh && cd /tmp/shirudo-demo
cp /bin/true ./payload && ./payload                                   # exec from a world-writable directory
curl -s -m 3 http://169.254.169.254/latest/meta-data/ >/dev/null 2>&1 || echo "imds: no route (observed anyway)"
bash -c 'echo probe > /dev/tcp/127.0.0.1/9' 2>/dev/null || true        # /dev/tcp redirect on the command line
echo "ssh-rsa AAAAB3NzaC1yc2E demo@intruder" >> /tmp/shirudo-demo/.ssh/authorized_keys   # persistence file opened for writing
python3 - <<'PY'
import socket
try:
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0).close(); print("raw packet socket: created")
except OSError as e:
    print("raw packet socket:", e)
PY
echo "== things the guards must refuse"
umount /run/shirudo/bpffs 2>&1 | sed 's/^/umount bpffs: /' | head -1
rm -f /var/lib/shirudo/eventlog 2>&1 | sed 's/^/rm eventlog: /' | head -1
python3 - <<'PY'
import ctypes, platform, struct
libc = ctypes.CDLL(None, use_errno=True)
nr = {"aarch64": 280, "x86_64": 321}[platform.machine()]
insns = struct.pack("<BBhi", 0xb7, 0, 0, 0) + struct.pack("<BBhi", 0x95, 0, 0, 0)   # r0 = 0; exit
buf, lic = ctypes.create_string_buffer(insns), ctypes.create_string_buffer(b"GPL")
attr = struct.pack("<IIQQIIQII", 1, 2, ctypes.addressof(buf), ctypes.addressof(lic), 0, 0, 0, 0, 0).ljust(128, b"\0")
for i in range(3):
    r = libc.syscall(nr, 5, ctypes.c_char_p(attr), len(attr))
    print("unsigned BPF_PROG_LOAD:", "ALLOWED?!" if r >= 0 else "refused, errno", ctypes.get_errno())
PY
echo "== scenario done $(date +%T)"
