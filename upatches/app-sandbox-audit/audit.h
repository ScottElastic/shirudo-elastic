/* SPDX-License-Identifier: GPL-2.0 OR BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */
/*
 * audit.h -- what app-sandbox refuses, as records.
 *
 * app-sandbox answers a refused exec, connect, send, socket or file operation with EACCES and says nothing else.  This table
 * records each refusal: which sandbox, which operation, which process, which target.  Repeats within an export interval are
 * counted, not stored again.  The enforcement code is unchanged; it calls deny_note() where it already returns -EACCES.
 */

#define AUD_EXEC	1u
#define AUD_CONNECT	2u
#define AUD_SENDMSG	3u
#define AUD_SOCKET	4u
#define AUD_CREATE	5u
#define AUD_RENAME	6u
#define AUD_WRITE	7u

struct deny_key {
	__u64 sandboxes;	/* the policy bits that refused */
	__u32 op;
	__u32 pid;
	__u32 family;		/* socket family; for AUD_SOCKET the socket family */
	__u32 port;		/* peer port; for AUD_SOCKET the socket type */
	__u8 data[64];		/* exec: the path; network: the address (4 or 16 bytes); files: name[32] then parent directory name[32] */
};

struct deny_val {
	__u64 count;
	__u64 first_ns;
	__u64 last_ns;
	__u64 cgroup;
	__u64 exe_ino;
	__u32 uid;
	__u32 ppid;
	__u32 exe_dev;
	__u32 _pad;
	char comm[16];
};

#define OBS_T		deny
#define OBS_T_MAP	deny
#define OBS_T_KEY	struct deny_key
#define OBS_T_VAL	struct deny_val
#define OBS_T_CAPACITY	512
#define OBS_T_BUCKETS	256
#define OBS_T_STEPS	8
#define OBS_T_MAGIC	0x594e4544u	/* "DENY" little-endian */
#define OBS_T_RECORD	256
#define OBS_T_EMIT	deny_emit_record
#include "obs_table.h"

static int deny_emit_record(struct serial_chunk *chunk, __u32 off,
			    const struct deny_entry __arena *e)
{
	*(__u64 *)&chunk->data[off + 8] = e->key.sandboxes;
	*(__u32 *)&chunk->data[off + 16] = e->key.op;
	*(__u32 *)&chunk->data[off + 20] = e->key.pid;
	*(__u32 *)&chunk->data[off + 24] = e->key.family;
	*(__u32 *)&chunk->data[off + 28] = e->key.port;
	*(__u64 *)&chunk->data[off + 32] = e->val.count;
	*(__u64 *)&chunk->data[off + 40] = e->val.first_ns;
	*(__u64 *)&chunk->data[off + 48] = e->val.last_ns;
	*(__u64 *)&chunk->data[off + 56] = e->val.cgroup;
	*(__u64 *)&chunk->data[off + 64] = e->val.exe_ino;
	*(__u32 *)&chunk->data[off + 72] = e->val.uid;
	*(__u32 *)&chunk->data[off + 76] = e->val.ppid;
	*(__u32 *)&chunk->data[off + 80] = e->val.exe_dev;
	*(__u32 *)&chunk->data[off + 84] = 0;
	obs_emit_bytes(chunk, off + 88, e->val.comm, 2);
	obs_emit_bytes(chunk, off + 104, e->key.data, 8);
	return 0;
}

/* The key is filled by the caller; the pid and the task's identity are added here. */
static __noinline void deny_note(struct deny_key *key)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct deny_entry __arena *e;
	struct task_struct *par;
	struct obs_exe exe = {};
	char comm[16] __attribute__((aligned(8))) = {};
	__u64 now = obs_now();
	int status;

	key->pid = obs_tgid();
	e = deny_touch(key, &status);
	if (!e)
		return;
	if (status == OBS_TOUCH_CREATED) {
		bpf_get_current_comm(comm, sizeof(comm));
		obs_copy_in(e->val.comm, comm, 2);
		e->val.first_ns = now;
		e->val.uid = (__u32)bpf_get_current_uid_gid();
		par = task->real_parent;
		e->val.ppid = par ? par->tgid : 0;
		e->val.cgroup = bpf_get_current_cgroup_id();
		if (!obs_exe_from_file(BPF_CORE_READ(task, mm, exe_file), &exe)) {
			e->val.exe_ino = exe.ino;
			e->val.exe_dev = exe.dev;
		}
	}
	__sync_fetch_and_add(&e->val.count, 1);
	e->val.last_ns = now;
}

static __always_inline void audit_exec(struct linux_binprm *bprm, __u64 sandboxes)
{
	struct deny_key key = {};

	key.op = AUD_EXEC;
	key.sandboxes = sandboxes;
	if (!bprm->file ||
	    bpf_d_path(&bprm->file->f_path, (char *)key.data, sizeof(key.data)) <= 0)
		bpf_probe_read_kernel_str(key.data, sizeof(key.data), bprm->filename);
	deny_note(&key);
}

static __always_inline void audit_net(__u32 op, __u64 sandboxes, __u16 family,
				      const struct sockaddr *address, int addrlen)
{
	struct deny_key key = {};
	struct sockaddr_in6 sin6;
	struct sockaddr_in sin;

	key.op = op;
	key.sandboxes = sandboxes;
	key.family = family;
	if (address && family == AF_INET && addrlen >= (int)sizeof(sin) &&
	    !bpf_probe_read_kernel(&sin, sizeof(sin), address)) {
		key.port = bpf_ntohs(sin.sin_port);
		__builtin_memcpy(key.data, &sin.sin_addr.s_addr, 4);
	} else if (address && family == AF_INET6 && addrlen >= (int)sizeof(sin6) &&
		   !bpf_probe_read_kernel(&sin6, sizeof(sin6), address)) {
		key.port = bpf_ntohs(sin6.sin6_port);
		__builtin_memcpy(key.data, &sin6.sin6_addr, 16);
	}
	deny_note(&key);
}

static __always_inline void audit_sock(__u64 sandboxes, int family, int type)
{
	struct deny_key key = {};

	key.op = AUD_SOCKET;
	key.sandboxes = sandboxes;
	key.family = family;
	key.port = type & SOCK_TYPE_MASK;
	deny_note(&key);
}

static __always_inline void audit_name(__u32 sbop, __u64 sandboxes, struct dentry *dentry)
{
	struct deny_key key = {};
	struct dentry *parent;

	key.op = sbop == SANDBOX_FIM_CREATE ? AUD_CREATE :
		 sbop == SANDBOX_FIM_RENAME ? AUD_RENAME : AUD_WRITE;
	key.sandboxes = sandboxes;
	if (dentry) {
		bpf_probe_read_kernel_str(key.data, 32, dentry->d_name.name);
		parent = dentry->d_parent;
		if (parent && parent != dentry)
			bpf_probe_read_kernel_str(&key.data[32], 32, parent->d_name.name);
	}
	deny_note(&key);
}
