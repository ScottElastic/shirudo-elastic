// SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause
/*
 * obs_proc.bpf.c -- process lineage: one record per exec and one per exit.
 *
 * The exec table of kernel-obs aggregates by executable image and knows
 * nothing of who started a process.  This table records every exec as an
 * event with the identity a process tree needs: the process, its parent,
 * its session leader, its group leader and its entry leader, each as a
 * pid and a start time, with the controlling terminal, the credentials,
 * the file named in the exec and the first bytes of its arguments.  An
 * exit is a second, smaller record for the same process.  A consumer
 * joins the two by pid and start time and builds the tree.
 *
 * The session leader and the group leader are found by walking up the
 * parents of the process; the entry leader is a heuristic, see
 * proc_entry() below.  Nothing here enforces.
 */

#define OBS_PROC_EXEC		1u
#define OBS_PROC_EXIT		2u

#define OBS_PROC_F_SESS_UNKNOWN	(1u << 0)	/* session leader is no ancestor */
#define OBS_PROC_F_GROUP_UNKNOWN (1u << 1)	/* group leader is no ancestor */
#define OBS_PROC_F_ARGS_TRUNC	(1u << 2)	/* arguments cut at the record size */
#define OBS_PROC_F_WALK_CUT	(1u << 3)	/* ancestor walk hit its depth limit */

#define OBS_ENTRY_UNKNOWN	0u
#define OBS_ENTRY_SSHD		1u
#define OBS_ENTRY_LOGIN		2u
#define OBS_ENTRY_INIT		3u		/* started by pid 1: a service or daemon */

#define OBS_PROC_COMM_LEN	16
#define OBS_PROC_FILE_LEN	96
#define OBS_PROC_ARGS_LEN	128		/* power of two: bounds the copy */
#define OBS_PROC_DEPTH		8
#define OBS_ARG_SEP		0x1f		/* argv elements are separated by US */

struct proc_key {
	__u64 ns;		/* boot time of the event, so every exec is its own entry */
	__u32 tgid;
	__u32 kind;
};

struct proc_val {
	__u64 start_ns;		/* boot time the process started */
	__u64 parent_start_ns;
	__u64 session_start_ns;
	__u64 group_start_ns;
	__u64 entry_start_ns;
	__u64 exe_ino;
	__u64 cgroup;
	__u32 ppid;
	__u32 sid;
	__u32 pgid;
	__u32 entry_pid;
	__u32 entry_type;
	__u32 tty;		/* major << 20 | minor, 0 without a controlling terminal */
	__u32 uid;
	__u32 euid;
	__u32 gid;
	__u32 flags;
	__u32 exit_code;
	__u32 exe_dev;
	char comm[OBS_PROC_COMM_LEN];
	char parent_comm[OBS_PROC_COMM_LEN];
	char session_comm[OBS_PROC_COMM_LEN];
	char entry_comm[OBS_PROC_COMM_LEN];
	char file[OBS_PROC_FILE_LEN];
	char args[OBS_PROC_ARGS_LEN];
};

/* What an exit record needs from the exec that preceded it, kept in task storage. */
struct proc_meta {
	__u64 session_start_ns;
	__u64 entry_start_ns;
	__u32 sid;
	__u32 entry_pid;
	__u32 entry_type;
	__u32 flags;
	char session_comm[OBS_PROC_COMM_LEN];
	char entry_comm[OBS_PROC_COMM_LEN];
	char scratch_comm[OBS_PROC_COMM_LEN];	/* staging for one comm at a time */
	char file[OBS_PROC_FILE_LEN];		/* staging for the exec'd file name and arguments:  */
	char args[OBS_PROC_ARGS_LEN];		/* the BPF stack is too small to hold them */
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct proc_meta);
} obs_i_proc_task SEC(".maps");

#define OBS_T		proc
#define OBS_T_MAP	proc
#define OBS_T_KEY	struct proc_key
#define OBS_T_VAL	struct proc_val
#define OBS_T_CAPACITY	2048
#define OBS_T_BUCKETS	1024
#define OBS_T_STEPS	8
#define OBS_T_MAGIC	0x434f5250u	/* "PROC" little-endian */
#define OBS_T_RECORD	512
#define OBS_T_EMIT	proc_emit_record
#include "obs_table.h"

static int proc_emit_record(struct serial_chunk *chunk, __u32 off,
			    const struct proc_entry __arena *e)
{
	*(__u32 *)&chunk->data[off + 8] = e->key.kind;
	*(__u32 *)&chunk->data[off + 12] = e->key.tgid;
	*(__u64 *)&chunk->data[off + 16] = e->key.ns;
	*(__u64 *)&chunk->data[off + 24] = e->val.start_ns;
	*(__u64 *)&chunk->data[off + 32] = e->val.parent_start_ns;
	*(__u64 *)&chunk->data[off + 40] = e->val.session_start_ns;
	*(__u64 *)&chunk->data[off + 48] = e->val.group_start_ns;
	*(__u64 *)&chunk->data[off + 56] = e->val.entry_start_ns;
	*(__u64 *)&chunk->data[off + 64] = e->val.exe_ino;
	*(__u64 *)&chunk->data[off + 72] = e->val.cgroup;
	*(__u32 *)&chunk->data[off + 80] = e->val.ppid;
	*(__u32 *)&chunk->data[off + 84] = e->val.sid;
	*(__u32 *)&chunk->data[off + 88] = e->val.pgid;
	*(__u32 *)&chunk->data[off + 92] = e->val.entry_pid;
	*(__u32 *)&chunk->data[off + 96] = e->val.entry_type;
	*(__u32 *)&chunk->data[off + 100] = e->val.tty;
	*(__u32 *)&chunk->data[off + 104] = e->val.uid;
	*(__u32 *)&chunk->data[off + 108] = e->val.euid;
	*(__u32 *)&chunk->data[off + 112] = e->val.gid;
	*(__u32 *)&chunk->data[off + 116] = e->val.flags;
	*(__u32 *)&chunk->data[off + 120] = e->val.exit_code;
	*(__u32 *)&chunk->data[off + 124] = e->val.exe_dev;
	obs_emit_bytes(chunk, off + 128, e->val.comm, OBS_PROC_COMM_LEN / 8);
	obs_emit_bytes(chunk, off + 144, e->val.parent_comm, OBS_PROC_COMM_LEN / 8);
	obs_emit_bytes(chunk, off + 160, e->val.session_comm, OBS_PROC_COMM_LEN / 8);
	obs_emit_bytes(chunk, off + 176, e->val.entry_comm, OBS_PROC_COMM_LEN / 8);
	obs_emit_bytes(chunk, off + 192, e->val.file, OBS_PROC_FILE_LEN / 8);
	obs_emit_bytes(chunk, off + 288, e->val.args, OBS_PROC_ARGS_LEN / 8);
	return 0;
}

static __always_inline void proc_zero(void *p, __u32 words)
{
	__u64 *d = p;
	__u32 i;

#pragma clang loop unroll(disable)
	for (i = 0; i < words; i++) {
		barrier_var(i);
		d[i] = 0;
	}
}

/* sshd and login start a session from outside: the entry points of a login. */
static __always_inline __u32 proc_entry_kind(const struct task_struct *t)
{
	char c[8] = {};

	if (bpf_probe_read_kernel(c, 5, t->comm))
		return OBS_ENTRY_UNKNOWN;
	if (c[0] == 's' && c[1] == 's' && c[2] == 'h' && c[3] == 'd')
		return OBS_ENTRY_SSHD;
	if (c[0] == 'l' && c[1] == 'o' && c[2] == 'g' && c[3] == 'i' && c[4] == 'n')
		return OBS_ENTRY_LOGIN;
	return OBS_ENTRY_UNKNOWN;
}

/* Copy the comm of the ancestor `hops` parents above `from` into dst. */
static __always_inline void proc_ancestor_comm(struct task_struct *from,
					       int hops, char *dst)
{
	struct task_struct *t = from;
	int i;

#pragma clang loop unroll(disable)
	for (i = 0; i < OBS_PROC_DEPTH; i++) {
		if (i >= hops || !t)
			break;
		t = t->real_parent;
	}
	if (t)
		bpf_probe_read_kernel_str(dst, OBS_PROC_COMM_LEN, t->comm);
}

static __always_inline __u32 proc_dev(const struct tty_struct *tty)
{
	const struct tty_driver *drv;

	if (!tty)
		return 0;
	drv = tty->driver;
	if (!drv)
		return 0;
	return ((__u32)drv->major << 20) | ((__u32)(drv->minor_start + tty->index) & 0xfffff);
}

/*
 * The absolute path of the image being executed.  A tracepoint cannot call
 * bpf_d_path(), and the name in the bprm is whatever the caller typed
 * ("./payload"), so this sleepable hook resolves the path into the task's
 * storage first.  It runs once per binfmt pass (a script, then its
 * interpreter) and always before sched_process_exec, so the pass the
 * tracepoint sees is the last: the interpreter for a script.
 */
SEC("lsm.s/bprm_check_security")
int BPF_PROG(obs_proc_path, struct linux_binprm *bprm)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct proc_meta *pm;
	struct file *filp;

	filp = bprm->file;
	if (!filp)
		return 0;
	pm = bpf_task_storage_get(&obs_i_proc_task, task, 0,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!pm)
		return 0;
	proc_zero(pm->file, OBS_PROC_FILE_LEN / 8);
	if (bpf_d_path(&filp->f_path, pm->file, OBS_PROC_FILE_LEN) <= 0)
		proc_zero(pm->file, OBS_PROC_FILE_LEN / 8);
	return 0;
}

/*
 * Pick ancestor idx out of the three arrays.  A variable index into a stack
 * array becomes `base | idx` after clang's add-to-or rewrite, which the
 * verifier cannot follow; a fully unrolled loop reads at constant offsets.
 */
static __always_inline void proc_pick(int idx, const __u32 *atg, const __u64 *ast,
				      const __u8 *ak, __u32 *tg, __u64 *st, __u32 *kd)
{
	int i;

	*tg = 0;
	*st = 0;
	*kd = 0;
#pragma clang loop unroll(full)
	for (i = 0; i < OBS_PROC_DEPTH; i++) {
		if (i == idx) {
			*tg = atg[i];
			*st = ast[i];
			*kd = ak[i];
		}
	}
}

/*
 * One exec: runs once the new image is in place, so the argument area of
 * the new mm is set and `current` is the exec'ing task.
 *
 * The entry leader starts at the session leader and climbs while the
 * parent is an ordinary ancestor or an sshd/login process, and stops
 * below a pid 1 child.  An sshd whose own parent is pid 1 is the
 * listener shared by every connection; it is never an entry leader, so
 * each connection's top sshd below it is.  A service or a cron job
 * climbs to the child of init that owns it.  Tasks that daemonised and
 * were reparented to init have no session leader among their ancestors:
 * the record says so with OBS_PROC_F_SESS_UNKNOWN.
 */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(obs_proc_exec, struct task_struct *p, pid_t old_pid,
	     struct linux_binprm *bprm)
{
	struct task_struct *par, *t;
	struct signal_struct *sig;
	struct proc_entry __arena *e;
	struct proc_key key = {};
	struct proc_meta *pm;
	struct obs_exe exe = {};
	__u64 start, ast[OBS_PROC_DEPTH] = {};
	__u32 atg[OBS_PROC_DEPTH] = {};
	__u8 ak[OBS_PROC_DEPTH] = {};
	__u32 tgid, sid = 0, pgid = 0, self_kind, flags = 0, ptg, pkd;
	__u64 pst;
	int status, i, n = 0, sl = -2, gl = -2, cur;
	const struct cred *cred;
	struct pid *spid, *gpid;
	struct mm_struct *mm;
	__u64 a0, a1, len;

	pm = bpf_task_storage_get(&obs_i_proc_task, p, 0,
				  BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (!pm)
		return 0;
	tgid = p->tgid;
	start = p->start_boottime;
	key.ns = obs_now();
	key.tgid = tgid;
	key.kind = OBS_PROC_EXEC;
	e = proc_touch(&key, &status);
	if (!e)
		return 0;

	sig = p->signal;
	if (sig) {
		spid = sig->pids[PIDTYPE_SID];
		gpid = sig->pids[PIDTYPE_PGID];
		if (spid)
			sid = spid->numbers[0].nr;
		if (gpid)
			pgid = gpid->numbers[0].nr;
		e->val.tty = proc_dev(sig->tty);
	}
	if (sid == tgid)
		sl = -1;
	if (pgid == tgid)
		gl = -1;

	/* ancestors, nearest first, until pid 1 or the depth limit */
	par = p->real_parent;
	e->val.ppid = par ? par->tgid : 0;
	e->val.parent_start_ns = par ? par->start_boottime : 0;
	t = par;
#pragma clang loop unroll(full)
	for (i = 0; i < OBS_PROC_DEPTH; i++) {
		__u32 tg;

		if (!t)
			break;
		tg = t->tgid;
		if (tg <= 1)
			break;
		atg[i] = tg;
		ast[i] = t->start_boottime;
		ak[i] = proc_entry_kind(t);
		if (sl == -2 && tg == sid)
			sl = i;
		if (gl == -2 && tg == pgid)
			gl = i;
		n = i + 1;
		t = t->real_parent;
	}
	if (n == OBS_PROC_DEPTH && t && t->tgid > 1)
		flags |= OBS_PROC_F_WALK_CUT;

	e->val.start_ns = start;
	e->val.sid = sid;
	e->val.pgid = pgid;
	proc_pick(sl, atg, ast, ak, &ptg, &pst, &pkd);
	if (sl == -1) {
		e->val.session_start_ns = start;
	} else if (sl >= 0 && sl < OBS_PROC_DEPTH) {
		e->val.session_start_ns = pst;
	} else {
		e->val.session_start_ns = 0;
		flags |= OBS_PROC_F_SESS_UNKNOWN;
	}
	proc_pick(gl, atg, ast, ak, &ptg, &pst, &pkd);
	if (gl == -1)
		e->val.group_start_ns = start;
	else if (gl >= 0 && gl < OBS_PROC_DEPTH)
		e->val.group_start_ns = pst;
	else
		flags |= OBS_PROC_F_GROUP_UNKNOWN;

	/* entry leader: climb from the session leader (cur == -1 is the process itself) */
	self_kind = proc_entry_kind(p);
	/* an sshd or login process starts its own session group: climb from itself, not from a session leader above it */
	cur = (self_kind || sl < -1) ? -1 : sl;
#pragma clang loop unroll(full)
	for (i = 0; i < OBS_PROC_DEPTH; i++) {
		int nxt = cur + 1;

		if (nxt >= n || nxt >= OBS_PROC_DEPTH)
			break;
		proc_pick(nxt, atg, ast, ak, &ptg, &pst, &pkd);
		if (pkd == OBS_ENTRY_SSHD && nxt + 1 >= n)
			break;		/* the listener: each connection is its own entry */
		cur = nxt;
	}
	proc_pick(cur, atg, ast, ak, &ptg, &pst, &pkd);
	if (cur < 0) {
		e->val.entry_pid = tgid;
		e->val.entry_start_ns = start;
		e->val.entry_type = self_kind ? self_kind : OBS_ENTRY_INIT;
	} else if (cur < OBS_PROC_DEPTH) {
		e->val.entry_pid = ptg;
		e->val.entry_start_ns = pst;
		e->val.entry_type = pkd ? pkd : OBS_ENTRY_INIT;
	}

	cred = p->cred;
	if (cred) {
		e->val.euid = cred->euid.val;
		e->val.uid = cred->uid.val;
		e->val.gid = cred->gid.val;
	}
	if (!obs_exe_from_file(bprm->file, &exe)) {
		e->val.exe_ino = exe.ino;
		e->val.exe_dev = exe.dev;
	}
	e->val.cgroup = bpf_get_current_cgroup_id();

	/* comms: the process, its parent, its session leader, its entry leader */
	proc_zero(pm->scratch_comm, OBS_PROC_COMM_LEN / 8);
	bpf_probe_read_kernel_str(pm->scratch_comm, OBS_PROC_COMM_LEN, p->comm);
	obs_copy_in(e->val.comm, pm->scratch_comm, OBS_PROC_COMM_LEN / 8);
	proc_zero(pm->scratch_comm, OBS_PROC_COMM_LEN / 8);
	if (par)
		bpf_probe_read_kernel_str(pm->scratch_comm, OBS_PROC_COMM_LEN, par->comm);
	obs_copy_in(e->val.parent_comm, pm->scratch_comm, OBS_PROC_COMM_LEN / 8);

	proc_zero(pm->session_comm, OBS_PROC_COMM_LEN / 8);
	if (sl == -1)
		bpf_probe_read_kernel_str(pm->session_comm, OBS_PROC_COMM_LEN, p->comm);
	else if (sl >= 0)
		proc_ancestor_comm(par, sl, pm->session_comm);
	proc_zero(pm->entry_comm, OBS_PROC_COMM_LEN / 8);
	if (cur < 0)
		bpf_probe_read_kernel_str(pm->entry_comm, OBS_PROC_COMM_LEN, p->comm);
	else
		proc_ancestor_comm(par, cur, pm->entry_comm);
	obs_copy_in(e->val.session_comm, pm->session_comm, OBS_PROC_COMM_LEN / 8);
	obs_copy_in(e->val.entry_comm, pm->entry_comm, OBS_PROC_COMM_LEN / 8);

	/* the absolute path obs_proc_path resolved; else the name as the caller wrote it */
	if (pm->file[0] != '/') {
		proc_zero(pm->file, OBS_PROC_FILE_LEN / 8);
		bpf_probe_read_kernel_str(pm->file, OBS_PROC_FILE_LEN, bprm->filename);
	}
	obs_copy_in(e->val.file, pm->file, OBS_PROC_FILE_LEN / 8);

	/* the first bytes of argv, elements separated by US instead of NUL */
	proc_zero(pm->args, OBS_PROC_ARGS_LEN / 8);
	mm = p->mm;
	if (mm) {
		a0 = mm->arg_start;
		a1 = mm->arg_end;
		len = a1 > a0 ? a1 - a0 : 0;
		if (len >= OBS_PROC_ARGS_LEN) {
			len = OBS_PROC_ARGS_LEN - 1;
			flags |= OBS_PROC_F_ARGS_TRUNC;
		}
		len &= OBS_PROC_ARGS_LEN - 1;
		if (len && !bpf_probe_read_user(pm->args, len, (void *)a0)) {
#pragma clang loop unroll(disable)
			for (i = 0; i < OBS_PROC_ARGS_LEN - 1; i++) {
				if ((__u64)i + 1 >= len)
					break;
				if (!pm->args[i])
					pm->args[i] = OBS_ARG_SEP;
			}
		}
	}
	obs_copy_in(e->val.args, pm->args, OBS_PROC_ARGS_LEN / 8);
	e->val.flags = flags;

	/* what the exit record will need */
	pm->sid = sid;
	pm->session_start_ns = e->val.session_start_ns;
	pm->entry_pid = e->val.entry_pid;
	pm->entry_start_ns = e->val.entry_start_ns;
	pm->entry_type = e->val.entry_type;
	pm->flags = flags;
	return 0;
}

/* One exit per process, not per thread: group_dead is set for the last thread. */
SEC("tp_btf/sched_process_exit")
int BPF_PROG(obs_proc_exit, struct task_struct *p, bool group_dead)
{
	struct proc_entry __arena *e;
	struct proc_key key = {};
	struct task_struct *par;
	struct proc_meta *pm;
	char buf[OBS_PROC_COMM_LEN] = {};
	const struct cred *cred;
	int status;

	if (!group_dead)
		return 0;
	key.ns = obs_now();
	key.tgid = p->tgid;
	key.kind = OBS_PROC_EXIT;
	e = proc_touch(&key, &status);
	if (!e)
		return 0;
	e->val.start_ns = p->start_boottime;
	e->val.exit_code = p->exit_code;
	par = p->real_parent;
	if (par) {
		e->val.ppid = par->tgid;
		e->val.parent_start_ns = par->start_boottime;
	}
	cred = p->cred;
	if (cred) {
		e->val.euid = cred->euid.val;
		e->val.uid = cred->uid.val;
		e->val.gid = cred->gid.val;
	}
	e->val.cgroup = bpf_get_current_cgroup_id();
	bpf_probe_read_kernel_str(buf, OBS_PROC_COMM_LEN, p->comm);
	obs_copy_in(e->val.comm, buf, OBS_PROC_COMM_LEN / 8);
	pm = bpf_task_storage_get(&obs_i_proc_task, p, 0, 0);
	if (pm) {
		e->val.sid = pm->sid;
		e->val.session_start_ns = pm->session_start_ns;
		e->val.entry_pid = pm->entry_pid;
		e->val.entry_start_ns = pm->entry_start_ns;
		e->val.entry_type = pm->entry_type;
		e->val.flags = pm->flags;
		obs_copy_in(e->val.session_comm, pm->session_comm, OBS_PROC_COMM_LEN / 8);
		obs_copy_in(e->val.entry_comm, pm->entry_comm, OBS_PROC_COMM_LEN / 8);
	}
	return 0;
}
