#!/usr/bin/env python3
"""Generate the ECS ingest pipelines of the `shirudo` package.

Input contract (what the reference collector hands Elasticsearch, see collector/shirudo-contrib.yaml):

    host.name, service.version                      from the OTLP resource
    shirudo.map.name, shirudo.upatch.name           which map of which upatch
    shirudo.export_time_unix_nano                   OTLP timeUnixNano of the document
    shirudo.interval.{since_unix_nano,used,overflow,lost,peek}   the snapshot's interval header
    shirudo.record                                  ONE decoder record (map snapshots) or the parsed keepalive body
    event.original                                  keepalive only: the exact body string the TPM quoted
    shirudo.quote                                   keepalive only

Output: ECS fields plus shirudo.* (see data_stream/*/fields). shirudo.record is removed.
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "package" / "shirudo" / "data_stream"

PRE = r"""
long num(def v) {
  if (v == null) { return 0L; }
  if (v instanceof Number) { return ((Number) v).longValue(); }
  String s = v.toString();
  int dot = s.indexOf('.');
  return Long.parseLong(dot > 0 ? s.substring(0, dot) : s);   // the collector's JSON parser sends integers as 5461.0
}
String iso(def v) {
  if (v == null) { return null; }
  long ns = num(v);
  return ns == 0L ? null : Instant.ofEpochMilli(ns / 1000000L).toString();
}
String str(def v) { return v == null ? null : v.toString(); }
Map mp(def v) { return v instanceof Map ? (Map) v : new HashMap(); }
String eid(String h, long pid, def startNs) { return h + '-' + pid + '-' + (startNs == null ? '0' : startNs.toString()); }
Map ensure(Map m, String k) { if (!(m.get(k) instanceof Map)) { m.put(k, new HashMap()); } return (Map) m.get(k); }
def r = ctx.shirudo?.record;
if (r == null) { throw new IllegalArgumentException('shirudo.record is missing'); }
Map sh = ctx.shirudo;
Map ev = ensure(ctx, 'event');
String exported = iso(sh.export_time_unix_nano);
if (exported != null) { sh.export_time = exported; }
if (sh.interval instanceof Map) {
  Map iv = sh.interval;
  String since = iso(iv.since_unix_nano);
  iv.remove('since_unix_nano');
  if (since != null) { iv.since = since; }
}
"""

AGG = r"""
String first = iso(r.first_seen_unix_nano);
String last = iso(r.last_seen_unix_nano);
ctx['@timestamp'] = last != null ? last : exported;
if (first != null) { ev.start = first; }
if (last != null) { ev.end = last; }
Map rc = new HashMap();
long cnt = r.count != null ? num(r.count) : (r.exec_count != null ? num(r.exec_count) : (r.attempts != null ? num(r.attempts) : (r.answer_count != null ? num(r.answer_count) : 1L)));
rc.count = cnt;
if (first != null) { rc.first_seen = first; }
if (last != null) { rc.last_seen = last; }
"""

TAIL = r"""
sh.remove('record');
sh.remove('export_time_unix_nano');
"""

CAPS = ("CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE NET_BIND_SERVICE "
        "NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT SYS_PTRACE SYS_PACCT SYS_ADMIN "
        "SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE "
        "MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ PERFMON BPF CHECKPOINT_RESTORE").split()


def lst(names):
    return "[" + ", ".join(f"'{n}'" for n in names) + "]"


# ---------------------------------------------------------------------------------------------------- health
from gen_package import INTEGRITY, TAMPER, snake  # noqa: E402

HEALTH = PRE + r"""
String ts = exported;
if (ts != null) { ctx['@timestamp'] = ts; }
String verdict = str(r.verdict);
int sev = verdict == 'ok' ? 9 : ((verdict == 'degraded' || verdict == 'init-pending' || verdict == 'reboot-pending') ? 13 : 17);
ev.severity = sev;
ev.kind = 'event'; ev.category = ['host']; ev.type = ['info']; ev.action = 'keepalive'; ev.provider = 'shirudo';
ctx.log = ['level': sev == 9 ? 'info' : (sev == 13 ? 'warn' : 'error')];
Map host = ensure(ctx, 'host');
host.boot = ['id': r.boot_id];
host.os = ['kernel': r.kernel_release];
if (r.schema != null) { sh.schema = r.schema; }
if (r.version_id != null) { sh.version_id = r.version_id; }
if (r.config_root != null) { sh.config_root = r.config_root; }
Map img = new HashMap();
if (r.image_id != null) { img.id = r.image_id; }
if (r.image_version != null) { img.version = r.image_version; }
if (r.image_root != null) { img.root = r.image_root; }
if (!img.isEmpty()) { sh.image = img; }
long cond = num(r.cond);
long flags = num(r.flags);
def cn = %(CONDS)s;
def st = ['not_evaluated', 'ok', 'warn', 'alert'];
Map c = new HashMap();
for (int i = 0; i < cn.size(); i++) { c.put(cn.get(i), st.get((int) ((cond >> (2 * i)) & 3L))); }
def fnm = %(FLAGS)s;
Map fl = new HashMap();
for (int i = 0; i < fnm.size(); i++) { fl.put(fnm.get(i), ((flags >> i) & 1L) == 1L); }
sh.health = ['verdict': verdict, 'condition': c, 'flag': fl, 'cond_raw': cond, 'flags_raw': flags];
def tn = %(TAMPER)s;
Map tm = new HashMap();
long tt = 0L;
if (r.tamper instanceof List) {
  for (int i = 0; i < r.tamper.size(); i++) {
    long v = num(r.tamper.get(i));
    tm.put(i < tn.size() ? tn.get(i) : 'counter_' + i, v);
    tt += v;
  }
  tm.total = tt;
  sh.tamper = tm;
}
def in_ = %(INTEGRITY)s;
Map im = new HashMap();
long it = 0L;
if (r.integrity instanceof List) {
  for (int i = 0; i < r.integrity.size(); i++) {
    long v = num(r.integrity.get(i));
    im.put(i < in_.size() ? in_.get(i) : 'counter_' + i, v);
    it += v;
  }
  im.total = it;
  sh.integrity = im;
}
Map tree = new HashMap();
for (String k : ['tree_id', 'generation', 'base_seq', 'last_seq', 'base_root', 'projection_root', 'mask']) {
  if (r.get(k) != null) { tree.put(k == 'tree_id' ? 'id' : k, r.get(k)); }
}
if (!tree.isEmpty()) { sh.tree = tree; }
Map up = new HashMap();
if (r.set_sha256 != null) { up.set_sha256 = r.set_sha256; }
if (r.count != null) { up.count = num(r.count); }
if (r.not_ok != null) { up.not_ok = num(r.not_ok); }
if (!up.isEmpty()) { sh.upatches = up; }
""" % dict(CONDS=lst([snake(x) for x in ("LsmAttached", "KeyringSealed", "ChainIntact", "UpatchesMeasured", "TpmMeasured", "ConfigActive", "XdpCovered")]),
           FLAGS=lst(["register_rebound", "bound_late", "tree_log_mismatch", "tamper_unavailable", "tree_op_pending",
                      "snapshot_unsettled", "integrity_unavailable"]),
           TAMPER=lst([snake(x) for x in TAMPER]), INTEGRITY=lst([snake(x) for x in INTEGRITY])) + TAIL

# ---------------------------------------------------------------------------------------------------- exec
EXEC = PRE + AGG + r"""
Map pr = ensure(ctx, 'process');
if (r.name != null) { pr.name = r.name; }
if (r.path != null && r.path != '') { pr.executable = r.path; }
if (r.pid != null) { pr.pid = num(r.pid); }
if (r.euid != null) { pr.user = ['id': str(r.euid)]; }
if (r.uid != null) { pr.real_user = ['id': str(r.uid)]; }
def capnames = %(CAPS)s;
long cap = r.cap_effective == null ? 0L : Long.parseUnsignedLong(r.cap_effective.toString());
List caps = new ArrayList();
for (int i = 0; i < capnames.size(); i++) { if (((cap >>> i) & 1L) == 1L) { caps.add('CAP_' + capnames.get(i)); } }
if (!caps.isEmpty()) { pr.thread = ['capabilities': ['effective': caps]]; }
Map ex = new HashMap();
ex.interpreter = r.interpreter == true;
ex.caller_inferred = r.caller_inferred == true;
ex.path_truncated = r.path_truncated == true;
ex.cap_effective = Long.toHexString(cap);
if (r.caller instanceof Map) { ex.caller = ['dev': r.caller.dev, 'ino': str(r.caller.ino)]; }
sh.exec = ex;
if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
sh.record = rc;
ev.kind = 'event'; ev.category = ['process']; ev.type = ['start']; ev.action = 'exec'; ev.provider = 'kernel-obs';
""" % dict(CAPS=lst(CAPS)) + TAIL.replace("sh.remove('record');\n", "")

# ---------------------------------------------------------------------------------------------------- network
NETWORK = PRE + AGG + r"""
String m = str(sh.map?.name);
Map net = new HashMap();
Map src = new HashMap();
Map dst = new HashMap();
List ips = new ArrayList();
String addr = r.address == null ? null : r.address.toString();
int fam = r.family instanceof Number ? ((Number) r.family).intValue() : 0;
ev.kind = 'event'; ev.provider = 'kernel-obs';
ev.category = ['network'];
String proto = r.proto == null ? null : r.proto.toString().toLowerCase();
if (m == 'net' || m == 'watch') {
  String role = m == 'watch' ? 'initiator' : str(r.role);
  if (proto != null) { net.transport = proto; }
  net.type = fam == 2 ? 'ipv4' : (fam == 10 ? 'ipv6' : null);
  long txb = num(r.tx_bytes); long rxb = num(r.rx_bytes); long txp = num(r.tx_packets); long rxp = num(r.rx_packets);
  if (role == 'initiator') {
    net.direction = 'egress';
    if (addr != null) { dst.ip = addr; }
    if (num(r.port) > 0) { dst.port = num(r.port); }
    src.bytes = txb; dst.bytes = rxb; src.packets = txp; dst.packets = rxp;
  } else {
    net.direction = 'ingress';
    if (addr != null) { src.ip = addr; }
    if (num(r.port) > 0) { src.port = num(r.port); }
    src.bytes = rxb; dst.bytes = txb; src.packets = rxp; dst.packets = txp;
  }
  net.bytes = txb + rxb; net.packets = txp + rxp;
  ev.type = ['connection', 'start'];
  ev.action = m == 'watch' ? 'watchlist_connect' : 'network_flow';
  sh.net = ['role': role, 'family': fam == 2 ? 'inet' : (fam == 10 ? 'inet6' : 'other')];
  if (m == 'watch') {
    sh.watch = ['matched': true, 'attempts': num(r.attempts), 'category': (addr == '169.254.169.254' || addr == 'fd00:ec2::254') ? 'cloud-metadata' : 'watch-list'];
  }
} else if (m == 'listen') {
  if (proto != null) { net.transport = proto; }
  net.type = fam == 2 ? 'ipv4' : (fam == 10 ? 'ipv6' : null);
  if (addr != null) { dst.ip = addr; }
  if (num(r.port) > 0) { dst.port = num(r.port); }
  ev.type = ['start']; ev.action = r.kind == null ? 'listen' : r.kind.toString();
  sh.net = ['listen_kind': r.kind, 'backlog': num(r.backlog), 'family': fam == 2 ? 'inet' : (fam == 10 ? 'inet6' : 'other')];
} else if (m == 'socket') {
  Map o = r.owner instanceof Map ? r.owner : new HashMap();
  Map a = r.actor instanceof Map ? r.actor : new HashMap();
  ev.type = ['info']; ev.action = 'socket_' + str(r.operation);
  sh.socket = ['operation': r.operation, 'family': r.family_name, 'type': r.type_name, 'protocol': num(r.protocol),
               'bytes_requested': num(r.bytes_requested), 'owner': ['pid': o.pid], 'actor': ['pid': a.pid]];
  if (o.executable instanceof Map) { sh.executable = ['dev': o.executable.dev, 'ino': str(o.executable.ino)]; }
  if (o.cgroup_id != null) { sh.cgroup_id = str(o.cgroup_id); }
  if (a.pid != null) { ctx.process = ['pid': num(a.pid)]; }
}
if (m != 'socket') {
  if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
  if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
  if (r.pid != null) { ctx.process = ['pid': num(r.pid)]; }
}
if (net.type == null) { net.remove('type'); }
if (!net.isEmpty()) { ctx.network = net; }
if (!src.isEmpty()) { ctx.source = src; }
if (!dst.isEmpty()) { ctx.destination = dst; }
if (addr != null && addr != '') { ips.add(addr); ctx.related = ['ip': ips]; }
Map nrc = new HashMap();
nrc.count = cnt;
if (first != null) { nrc.first_seen = first; }
if (last != null) { nrc.last_seen = last; }
sh.record = nrc;
""" + TAIL.replace("sh.remove('record');\n", "")

# ---------------------------------------------------------------------------------------------------- dns
DNS = PRE + AGG + r"""
ev.kind = 'event'; ev.category = ['network']; ev.type = ['protocol', 'info']; ev.action = 'dns_answer'; ev.provider = 'kernel-obs';
String addr = r.address == null ? null : r.address.toString();
int fam = r.family instanceof Number ? ((Number) r.family).intValue() : 0;
Map dns = new HashMap();
dns.type = 'answer';
if (addr != null && addr != '') { dns.resolved_ip = [addr]; ctx.related = ['ip': [addr]]; }
List names = new ArrayList();
String best = null; long bestTs = -1L;
if (r.names instanceof List) {
  for (def n : r.names) {
    if (n.name == null) { continue; }
    names.add(n.name);
    long t = n.last_seen_unix_nano == null ? 0L : num(n.last_seen_unix_nano);
    if (t >= bestTs) { bestTs = t; best = n.name; }
  }
}
if (best != null) { dns.question = ['name': best]; }
ctx.dns = dns;
if (fam == 2) { ctx.network = ['type': 'ipv4']; } else if (fam == 10) { ctx.network = ['type': 'ipv6']; }
if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
sh.dns = ['answer_count': num(r.answer_count), 'names': names];
sh.record = rc;
""" + TAIL.replace("sh.remove('record');\n", "")

# ---------------------------------------------------------------------------------------------------- privilege
PRIV = PRE + AGG + r"""
String kind = str(r.kind);
ev.kind = 'event'; ev.provider = 'kernel-obs'; ev.action = kind;
if (kind == 'setuid_root' || kind == 'cred_anomaly') { ev.category = ['process', 'iam']; ev.type = ['change']; }
else if (kind == 'kernel_read_file' || kind == 'kernel_load_data' || kind == 'module_request') { ev.category = ['driver']; ev.type = ['info']; }
else if (kind == 'mount') { ev.category = ['host']; ev.type = ['change']; }
else if (kind == 'mmap_exec' || kind == 'mprotect_exec' || kind == 'userns_create') { ev.category = ['process']; ev.type = ['change']; }
else { ev.category = ['process']; ev.type = ['info']; }
Map pr = ensure(ctx, 'process');
if (r.name != null && r.name != '') { pr.name = r.name; }
if (r.pid != null) { pr.pid = num(r.pid); }
if (r.euid != null) { pr.user = ['id': str(r.euid)]; }
if (r.uid != null) { pr.real_user = ['id': str(r.uid)]; }
Map pv = new HashMap();
pv.kind = kind;
if (r.subtype != null) { pv.subtype = num(r.subtype); }
if (r.aux != null) { pv.aux = str(r.aux); }
if (r.detail != null && r.detail != '') { pv.detail = r.detail; }
sh.privilege = pv;
if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
sh.record = rc;
""" + TAIL.replace("sh.remove('record');\n", "")


# ---------------------------------------------------------------------------------------------------- process (lineage)
PROCESS = PRE + r"""
String host = ctx.host?.name;
String ts = iso(r.time_unix_nano);
if (ts != null) { ctx['@timestamp'] = ts; } else if (exported != null) { ctx['@timestamp'] = exported; }
boolean isExec = str(r.kind) == 'exec';
ev.kind = 'event'; ev.category = ['process']; ev.provider = 'kernel-obs-lineage';
ev.action = isExec ? 'exec' : 'end';
ev.type = isExec ? ['start'] : ['end'];
Map hostm = ensure(ctx, 'host');
if (hostm.id == null && host != null) { hostm.id = host; }
long pid = num(r.pid);
long tty = num(r.tty);
long uid = num(r.uid); long euid = num(r.euid); long gid = num(r.gid);
String startIso = iso(r.start_unix_nano);
Map pr = ensure(ctx, 'process');
pr.pid = pid;
pr.entity_id = eid(host, pid, r.start_unix_nano);
if (startIso != null) { pr.start = startIso; }
String comm = str(r.comm);
if (comm != null && comm != '') { pr.name = comm; }
// systemd starts helpers with fexecve, so the kernel names the thread after the fd: "9". The program is the executable's basename.
if (comm != null && comm != '') {
  boolean allDigits = true;
  for (int i = 0; i < comm.length(); i++) { if (!Character.isDigit(comm.charAt(i))) { allDigits = false; break; } }
  String exe0 = str(r.file);
  if (allDigits && exe0 != null && exe0.startsWith('/') && !exe0.startsWith('/proc/')) { pr.name = exe0.substring(exe0.lastIndexOf('/') + 1); }
}
pr.user = ['id': str(euid)]; pr.real_user = ['id': str(uid)]; pr.group = ['id': str(gid)];
ctx.user = ['id': str(euid)];
if (isExec) {
  String file = str(r.file);
  if (file != null && file != '') { pr.executable = file; }
  String raw = str(r.args);
  if (raw != null && raw != '') {
    List args = new ArrayList();
    String sep = String.valueOf((char) 31);   // US separates argv elements (see obs_proc.bpf.c)
    for (String a : raw.splitOnToken(sep)) { if (a != '') { args.add(a); } }
    if (!args.isEmpty()) { pr.args = args; pr.command_line = String.join(' ', args); }
    // systemd starts its helpers with fexecve: comm is the fd number and the file /proc/self/fd/N. The program is argv[0].
    if (file != null && file.startsWith('/proc/self/fd/') && !args.isEmpty() && ((String) args.get(0)).startsWith('/')) {
      String a0 = (String) args.get(0);
      pr.executable = a0;
      pr.name = a0.substring(a0.lastIndexOf('/') + 1);
    }
  }
  pr.interactive = tty != 0L;
  if (tty != 0L) { pr.tty = ['char_device': ['major': tty >>> 20, 'minor': tty & 0xfffffL]]; }
} else {
  if (ts != null) { pr.end = ts; }
  long ec = num(r.exit_code);
  long sig = ec & 0x7fL;
  pr.exit_code = sig == 0L ? ((ec >> 8) & 0xffL) : 128L + sig;
}
Map par = mp(r.parent);
if (par.pid != null && num(par.pid) > 0L) {
  Map pp = new HashMap();
  pp.pid = num(par.pid);
  pp.entity_id = eid(host, num(par.pid), par.start_unix_nano);
  if (iso(par.start_unix_nano) != null) { pp.start = iso(par.start_unix_nano); }
  if (par.comm != null && par.comm != '') { pp.name = par.comm; }
  pr.parent = pp;
}
// a leader that is the process itself (or one we could not find) is reported as the process: same_as_process
Map ses = mp(r.session);
boolean sesSelf = r.session_unknown == true || num(ses.pid) == 0L || (num(ses.pid) == pid && str(ses.start_unix_nano) == str(r.start_unix_nano));
Map sl = new HashMap();
sl.same_as_process = sesSelf;
sl.pid = sesSelf ? pid : num(ses.pid);
sl.entity_id = sesSelf ? pr.entity_id : eid(host, num(ses.pid), ses.start_unix_nano);
if (sesSelf) { if (startIso != null) { sl.start = startIso; } if (comm != null && comm != '') { sl.name = comm; } sl.interactive = tty != 0L; }
else { if (iso(ses.start_unix_nano) != null) { sl.start = iso(ses.start_unix_nano); } if (ses.comm != null && ses.comm != '') { sl.name = ses.comm; } }
pr.session_leader = sl;
Map ent = mp(r.entry);
boolean entSelf = num(ent.pid) == 0L || (num(ent.pid) == pid && str(ent.start_unix_nano) == str(r.start_unix_nano));
Map el = new HashMap();
el.same_as_process = entSelf;
el.pid = entSelf ? pid : num(ent.pid);
el.entity_id = entSelf ? pr.entity_id : eid(host, num(ent.pid), ent.start_unix_nano);
if (entSelf) { if (startIso != null) { el.start = startIso; } if (comm != null && comm != '') { el.name = comm; } }
else { if (iso(ent.start_unix_nano) != null) { el.start = iso(ent.start_unix_nano); } if (ent.comm != null && ent.comm != '') { el.name = ent.comm; } }
String et = str(ent.type);
el.entry_meta = ['type': (et == null || et == 'unknown') ? 'init' : et];
el.interactive = tty != 0L && entSelf;
pr.entry_leader = el;
Map gl = new HashMap();
boolean grpSelf = r.group_unknown == true || num(r.group?.pid) == 0L || num(mp(r.group).pid) == pid;
gl.same_as_process = true;
gl.pid = pid; gl.entity_id = pr.entity_id;
if (startIso != null) { gl.start = startIso; }
if (comm != null && comm != '') { gl.name = comm; }
if (!grpSelf) { Map g = mp(r.group); gl.same_as_process = false; gl.pid = num(g.pid); gl.entity_id = eid(host, num(g.pid), g.start_unix_nano); if (iso(g.start_unix_nano) != null) { gl.start = iso(g.start_unix_nano); } gl.remove('name'); }
pr.group_leader = gl;
Map fl = new HashMap();
fl.session_unknown = r.session_unknown == true;
fl.group_unknown = r.group_unknown == true;
fl.args_truncated = r.args_truncated == true;
fl.walk_cut = r.walk_cut == true;
sh.process = fl;
sh.process.tty = tty;
if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
""" + TAIL


# ---------------------------------------------------------------------------------------------------- block (app-sandbox refusals)
BLOCK = PRE + AGG + r"""
String op = str(r.op);
ev.kind = 'event'; ev.provider = 'app-sandbox-audit'; ev.outcome = 'failure'; ev.action = op + '_denied'; ev.reason = 'app-sandbox policy';
Map pr = ensure(ctx, 'process');
if (r.pid != null) { pr.pid = num(r.pid); }
if (r.comm != null && r.comm != '') { pr.name = r.comm; }
if (r.ppid != null) { pr.parent = ['pid': num(r.ppid)]; }
if (r.uid != null) { pr.user = ['id': str(r.uid)]; }
Map dn = new HashMap();
dn.operation = op;
long bits = num(r.sandboxes);
dn.sandbox_bits = bits;
List names = new ArrayList();
for (int i = 0; i < 32; i++) {
  if (((bits >> i) & 1L) == 1L) { names.add(i == 0 ? 'apache' : (i == 1 ? 'php-fpm' : 'policy-' + (1L << i))); }
}
dn.sandbox_names = names;
if (op == 'exec') {
  ev.category = ['process']; ev.type = ['denied'];
  String path = str(r.path);
  if (path != null && path != '') {
    dn.target = path;
    Map f = new HashMap(); f.path = path;
    int slash = path.lastIndexOf('/');
    f.name = slash >= 0 ? path.substring(slash + 1) : path;
    if (slash > 0) { f.directory = path.substring(0, slash); }
    ctx.file = f;
  }
} else if (op == 'connect' || op == 'sendmsg' || op == 'socket') {
  ev.category = ['network']; ev.type = ['connection', 'denied'];
  int fam = r.family instanceof Number ? ((Number) r.family).intValue() : 0;
  dn.family = fam;
  if (op == 'socket') { dn.socket_type = num(r.socket_type); dn.target = 'socket family ' + fam + ' type ' + num(r.socket_type); }
  else {
    Map net = new HashMap(); net.direction = 'egress';
    if (fam == 2) { net.type = 'ipv4'; } else if (fam == 10) { net.type = 'ipv6'; }
    ctx.network = net;
    String addr = str(r.address);
    Map dst = new HashMap();
    if (addr != null && addr != '') { dst.ip = addr; ctx.related = ['ip': [addr]]; }
    if (num(r.port) > 0) { dst.port = num(r.port); }
    if (!dst.isEmpty()) { ctx.destination = dst; }
    dn.target = (addr == null ? '?' : addr) + ':' + num(r.port);
  }
} else {
  ev.category = ['file']; ev.type = ['denied'];
  String name = str(r.name); String parent = str(r.parent);
  if (name != null && name != '') { ctx.file = ['name': name]; }
  if (parent != null && parent != '') { dn.parent = parent; }
  dn.target = (parent != null && parent != '' ? parent + '/' : '') + (name == null ? '' : name);
}
sh.deny = dn;
sh.record = rc;
if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
""" + TAIL.replace("sh.remove('record');\n", "")

# ---------------------------------------------------------------------------------------------------- file
FILE = PRE + AGG + r"""
ev.kind = 'event'; ev.category = ['file']; ev.action = 'open'; ev.provider = 'kernel-obs';
String mode = str(r.mode);
ev.type = mode == 'r' ? ['access'] : ['change', 'access'];
String path = str(r.path);
Map f = new HashMap();
if (path != null && path != '') {
  f.path = path;
  int slash = path.lastIndexOf('/');
  String name = slash >= 0 ? path.substring(slash + 1) : path;
  f.name = name;
  if (slash > 0) { f.directory = path.substring(0, slash); }
  int dot = name.lastIndexOf('.');
  if (dot > 0) { f.extension = name.substring(dot + 1); }
}
ctx.file = f;
Map pr = ensure(ctx, 'process');
if (r.pid != null) { pr.pid = num(r.pid); }
if (r.euid != null) { pr.user = ['id': str(r.euid)]; }
sh.file = ['mode': mode, 'rule': num(r.rule), 'fs_magic': str(r.fs_magic)];
if (r.executable instanceof Map) { sh.executable = ['dev': r.executable.dev, 'ino': str(r.executable.ino)]; }
if (r.cgroup_id != null) { sh.cgroup_id = str(r.cgroup_id); }
sh.record = rc;
""" + TAIL.replace("sh.remove('record');\n", "")


# ---------------------------------------------------------------------------------------------------- upatch (inventory)
UPATCH = PRE + r"""
if (exported != null) { ctx['@timestamp'] = exported; }
ev.kind = 'state'; ev.category = ['configuration']; ev.type = ['info']; ev.action = 'upatch_inventory'; ev.provider = 'shirudo';
Map up = ensure(sh, 'upatch');
up.name = str(r.name);
up.type = str(r.type);
up.payload_type = str(r.payload_type);
up.loaded = r.loaded == true;
up.archived = r.archived == true;
String h = str(r.payload_sha256);
if (h != null) { ensure(ensure(ctx, 'file'), 'hash').sha256 = h; }
if (sh.inventory instanceof Map && sh.inventory.schema != null) { sh.inventory.schema = num(sh.inventory.schema); }
""" + TAIL

SCRIPTS = {"health": HEALTH, "process": PROCESS, "block": BLOCK, "exec": EXEC, "network": NETWORK, "dns": DNS, "privilege": PRIV, "file": FILE, "upatch": UPATCH}


def pipeline(name: str, source: str) -> str:
    body = "\n".join(("        " + ln) if ln else "" for ln in source.strip("\n").split("\n"))
    reg = ""
    if name == "dns":
        reg = """  - registered_domain:
      field: dns.question.name
      target_field: dns.question
      ignore_missing: true
      ignore_failure: true
"""
    # the script copies the record into shirudo.record (rebuilt) for aggregated streams; health drops it
    keep = """  - append:
      field: tags
      value: preserve_original_event
      allow_duplicates: false
""" if name == "health" else ""
    return f"""---
description: Pipeline for Shirudo {name} records - maps the collector document to ECS.
processors:
  - set:
      field: ecs.version
      value: '9.5.0'
{keep}  - set:
      field: observer.vendor
      value: shirudo-dev
  - set:
      field: observer.product
      value: shirudo
  - script:
      tag: decode_{name}
      description: Decode the Shirudo record into ECS and shirudo.* fields.
      lang: painless
      source: |
{body}
{reg}  - set:
      field: observer.version
      copy_from: service.version
      ignore_empty_value: true
      if: ctx.service?.version != null
  - remove:
      field: service.version
      ignore_missing: true
      if: ctx.service?.name == null
  - set:
      field: event.ingested
      value: '{{{{_ingest.timestamp}}}}'
  - remove:
      field: shirudo.export_time_unix_nano
      ignore_missing: true
on_failure:
  - set:
      field: event.kind
      value: pipeline_error
  - append:
      field: error.message
      value: '{{{{{{ _ingest.on_failure_message }}}}}}'
  - append:
      field: tags
      value: preserve_original_event
      allow_duplicates: false
"""


def simple_pipeline(name: str) -> str:
    """For streams a job of ours writes in ECS form already (validation, exposure): stamp, nothing to decode."""
    return f"""---
description: Pipeline for Shirudo {name} documents - written by this package's own jobs in ECS form, so it only stamps them.
processors:
  - set:
      field: ecs.version
      value: '9.5.0'
  - set:
      field: observer.vendor
      value: shirudo-dev
  - set:
      field: observer.product
      value: shirudo
  - set:
      field: event.ingested
      value: '{{{{_ingest.timestamp}}}}'
on_failure:
  - set:
      field: event.kind
      value: pipeline_error
  - append:
      field: error.message
      value: '{{{{{{ _ingest.on_failure_message }}}}}}'
"""


def main():
    for name, src in SCRIPTS.items():
        p = OUT / name / "elasticsearch" / "ingest_pipeline" / "default.yml"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(pipeline(name, src))
    for name in ("validation", "exposure"):
        p = OUT / name / "elasticsearch" / "ingest_pipeline" / "default.yml"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(simple_pipeline(name))
    print("pipelines written:", ", ".join(list(SCRIPTS) + ["validation", "exposure"]))


if __name__ == "__main__":
    main()
