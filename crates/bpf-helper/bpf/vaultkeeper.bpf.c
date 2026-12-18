// SPDX-License-Identifier: GPL-3.0-only
//
// Vaultkeeper's BPF LSM programs (linux-ideas.md §12.3, linux-plan.md 4a). Fail-open for
// everything except Vaultkeeper's own files, sockets and processes: with empty maps nothing is
// enforced.
//
// A task is "Vaultkeeper" when its executable has an fs-verity digest in the root-owned
// `enrolled` map, it was not traced and had no seccomp user-notification filter when it became
// that executable, and it has only mapped executable code from root-owned files or enrolled
// files since. The verdict lives in task storage: set at exec, inherited by new tasks, measured
// lazily for tasks that existed before the programs were loaded.
//
// Protected places are directory inodes ({s_dev, i_ino}, registered per uid by the helper), not
// paths: a bind mount in a user namespace or a renamed ancestor leaves the dentries unchanged.
//
// Patterns after the kernel selftests progs/test_fsverity.c, progs/verifier_vfs_accept.c and
// progs/test_sig_in_xattr.c.

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

#define EPERM 1
#define DIGEST_SIZE 32
#define FS_VERITY_HASH_ALG_SHA256 1
// fsverity_digest header (alg, size) plus the largest digest (SHA-512).
#define DIGEST_BUF (4 + 64)
// A file deeper than this below a protected directory is not recognised; Vaultkeeper's own tree
// is three levels deep, and the walk is the cost every open of the user's files pays.
#define MAX_DEPTH 12
#define PROT_EXEC 0x4
#define VM_EXEC 0x4
#define FUSE_SUPER_MAGIC 0x65735546
#define PTRACE_MODE_ATTACH 0x02
#define SECCOMP_MODE_FILTER 2
#define S_IWGRP 00020
#define S_IWOTH 00002
#define MAX_SECCOMP_FILTERS 32

// Must match the helper's ABI constant; it refuses to talk to programs of another version.
#define VK_ABI 1

#define VERDICT_UNKNOWN 0
#define VERDICT_TRUSTED 1
#define VERDICT_UNTRUSTED 2

struct verdict {
	__u32 state;
	// The `status.generation` the verdict was taken at; an enrolment change re-measures.
	__u32 generation;
};

struct enrolled_value {
	// major << 16 | minor << 8 | patch of the enrolled release, 0 for a developer build.
	__u32 version;
	__u32 flags;
	__u64 enrolled_at;
};

struct dir_key {
	__u32 dev;
	__u32 pad;
	__u64 ino;
};

struct roots {
	struct dir_key data;
	struct dir_key run;
};

struct status {
	__u32 abi;
	__u32 generation;
	__u64 denials;
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u8[DIGEST_SIZE]);
	__type(value, struct enrolled_value);
} enrolled SEC(".maps");

// uid → that user's protected directories.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 256);
	__type(key, __u32);
	__type(value, struct roots);
} prefixes SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct status);
} status SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct verdict);
} verdicts SEC(".maps");

// The digest buffer: bpf_dynptr_from_mem takes map memory only (6.12), and per-CPU memory could
// be reused by a task that preempts this one. Always the calling task's own storage.
struct scratch {
	__u8 digest[DIGEST_BUF];
};

struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct scratch);
} scratch SEC(".maps");

static __always_inline struct status *current_status(void)
{
	__u32 zero = 0;
	return bpf_map_lookup_elem(&status, &zero);
}

static __always_inline __u32 generation(void)
{
	struct status *s = current_status();
	return s ? s->generation : 0;
}

static __always_inline int deny(void)
{
	struct status *s = current_status();
	if (s)
		__sync_fetch_and_add(&s->denials, 1);
	return -EPERM;
}

static __always_inline bool is_root(void)
{
	return (__u32)bpf_get_current_uid_gid() == 0;
}

// The digest of `file` is enrolled. A file without verity (-ENODATA) is not.
static __always_inline bool file_enrolled(struct file *file)
{
	struct scratch *buf = bpf_task_storage_get(&scratch, bpf_get_current_task_btf(), 0,
						   BPF_LOCAL_STORAGE_GET_F_CREATE);
	struct bpf_dynptr ptr;

	if (!buf)
		return false;
	bpf_dynptr_from_mem(buf->digest, sizeof(buf->digest), 0, &ptr);
	if (bpf_get_fsverity_digest(file, &ptr) < 0)
		return false;
	struct fsverity_digest *digest = (struct fsverity_digest *)buf->digest;
	if (digest->digest_algorithm != FS_VERITY_HASH_ALG_SHA256 ||
	    digest->digest_size != DIGEST_SIZE)
		return false;
	return bpf_map_lookup_elem(&enrolled, &buf->digest[4]) != NULL;
}

// A seccomp filter with a user-notification listener lets its supervisor answer the task's
// syscalls, for example with a file of zeroes for /dev/urandom.
static __always_inline bool has_notifier(struct task_struct *task)
{
	if (task->seccomp.mode != SECCOMP_MODE_FILTER)
		return false;
	struct seccomp_filter *filter = task->seccomp.filter;
	for (int i = 0; i < MAX_SECCOMP_FILTERS && filter; i++) {
		if (filter->notif)
			return true;
		filter = filter->prev;
	}
	// Too many filters to inspect: not trusted.
	return filter != NULL;
}

static __always_inline bool measure(struct task_struct *task)
{
	if (task->ptrace || has_notifier(task))
		return false;
	struct file *exe = bpf_get_task_exe_file(task);
	if (!exe)
		return false;
	bool trusted = file_enrolled(exe);
	bpf_put_file(exe);
	return trusted;
}

static __always_inline struct verdict *verdict_of(struct task_struct *task)
{
	return bpf_task_storage_get(&verdicts, task, 0, BPF_LOCAL_STORAGE_GET_F_CREATE);
}

static __always_inline bool is_vaultkeeper(struct task_struct *task)
{
	struct verdict *v = verdict_of(task);
	__u32 gen = generation();

	if (!v)
		return measure(task);
	if (v->state == VERDICT_UNKNOWN || v->generation != gen) {
		v->state = measure(task) ? VERDICT_TRUSTED : VERDICT_UNTRUSTED;
		v->generation = gen;
	}
	return v->state == VERDICT_TRUSTED;
}

static __always_inline bool current_is_vaultkeeper(void)
{
	return is_vaultkeeper(bpf_get_current_task_btf());
}

// Another task's verdict, never measured here: bpf_get_task_exe_file takes the task's
// alloc_lock, which ptrace_may_access and do_prlimit already hold when they call the hook
// (measuring there deadlocks the CPU). The verdict exists from the target's exec, its creation
// or its own first hook; a task that has done none of these since the programs were loaded
// counts as not Vaultkeeper.
static __always_inline bool known_vaultkeeper(struct task_struct *task)
{
	struct verdict *v = bpf_task_storage_get(&verdicts, task, 0, 0);
	return v && v->state == VERDICT_TRUSTED;
}

static __always_inline bool same_dir(struct inode *inode, const struct dir_key *key)
{
	return inode->i_ino == key->ino && inode->i_sb->s_dev == key->dev;
}

#define OUTSIDE 0
#define DATA 1
#define RUN 2

// Where `dentry` lies, walking up at most MAX_DEPTH parents. A negative dentry (a name about to
// be created) has no inode but its parents do.
static __always_inline int place_of(struct dentry *dentry, const struct roots *roots)
{
	for (int i = 0; i < MAX_DEPTH && dentry; i++) {
		struct inode *inode = dentry->d_inode;
		if (inode) {
			if (same_dir(inode, &roots->data))
				return DATA;
			if (same_dir(inode, &roots->run))
				return RUN;
		}
		struct dentry *parent = dentry->d_parent;
		if (parent == dentry)
			break;
		dentry = parent;
	}
	return OUTSIDE;
}

static __always_inline const struct roots *roots_of(struct inode *inode)
{
	if (!inode)
		return NULL;
	__u32 uid = inode->i_uid.val;
	return bpf_map_lookup_elem(&prefixes, &uid);
}

// The common rule: the owner registered protected directories, the dentry is inside one, and the
// caller is neither root nor Vaultkeeper.
static __always_inline int gate(struct dentry *dentry, struct inode *owner_inode)
{
	const struct roots *roots = roots_of(owner_inode);
	if (!roots || is_root())
		return 0;
	if (place_of(dentry, roots) == OUTSIDE)
		return 0;
	if (current_is_vaultkeeper())
		return 0;
	return deny();
}

SEC("lsm/file_open")
int BPF_PROG(vk_file_open, struct file *file)
{
	return gate(file->f_path.dentry, file->f_inode);
}

SEC("lsm/path_unlink")
int BPF_PROG(vk_path_unlink, const struct path *dir, struct dentry *dentry)
{
	return gate(dentry, dir->dentry->d_inode);
}

SEC("lsm/path_rmdir")
int BPF_PROG(vk_path_rmdir, const struct path *dir, struct dentry *dentry)
{
	return gate(dentry, dir->dentry->d_inode);
}

SEC("lsm/path_mkdir")
int BPF_PROG(vk_path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode)
{
	return gate(dentry, dir->dentry->d_inode);
}

// Also every Unix socket bind: a socket squatting a name under the runtime directory.
SEC("lsm/path_mknod")
int BPF_PROG(vk_path_mknod, const struct path *dir, struct dentry *dentry, umode_t mode,
	     unsigned int dev)
{
	return gate(dentry, dir->dentry->d_inode);
}

SEC("lsm/path_symlink")
int BPF_PROG(vk_path_symlink, const struct path *dir, struct dentry *dentry,
	     const char *old_name)
{
	return gate(dentry, dir->dentry->d_inode);
}

// A hard link would give a protected file a second name outside the directory.
SEC("lsm/path_link")
int BPF_PROG(vk_path_link, struct dentry *old_dentry, const struct path *new_dir,
	     struct dentry *new_dentry)
{
	int ret = gate(old_dentry, old_dentry->d_inode);
	if (ret)
		return ret;
	return gate(new_dentry, new_dir->dentry->d_inode);
}

SEC("lsm/path_rename")
int BPF_PROG(vk_path_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	int ret = gate(old_dentry, old_dir->dentry->d_inode);
	if (ret)
		return ret;
	return gate(new_dentry, new_dir->dentry->d_inode);
}

SEC("lsm/path_truncate")
int BPF_PROG(vk_path_truncate, const struct path *path)
{
	return gate(path->dentry, path->dentry->d_inode);
}

SEC("lsm/path_chmod")
int BPF_PROG(vk_path_chmod, const struct path *path, umode_t mode)
{
	return gate(path->dentry, path->dentry->d_inode);
}

SEC("lsm/path_chown")
// uid and gid are passed by value as kuid_t/kgid_t; only the path matters here.
int BPF_PROG(vk_path_chown, const struct path *path)
{
	return gate(path->dentry, path->dentry->d_inode);
}

#define SSH_SOCKET_LEN 16
static const char ssh_socket[SSH_SOCKET_LEN] = "ssh-agent.sock";

static __always_inline bool is_ssh_socket(struct dentry *dentry)
{
	char name[SSH_SOCKET_LEN] = {};
	const unsigned char *src = dentry->d_name.name;

	if (dentry->d_name.len != sizeof("ssh-agent.sock") - 1)
		return false;
	if (bpf_probe_read_kernel(name, sizeof("ssh-agent.sock"), src) < 0)
		return false;
	for (int i = 0; i < SSH_SOCKET_LEN; i++)
		if (name[i] != ssh_socket[i])
			return false;
	return true;
}

// Connecting to the daemon's sockets; the SSH agent socket stays open to ssh and git, which ask
// for approval per request instead.
SEC("lsm/unix_stream_connect")
int BPF_PROG(vk_unix_stream_connect, struct sock *sock, struct sock *other, struct sock *newsk)
{
	struct unix_sock *listener = bpf_skc_to_unix_sock(other);
	if (!listener)
		return 0;
	struct dentry *dentry = listener->path.dentry;
	if (!dentry)
		return 0;
	const struct roots *roots = roots_of(dentry->d_inode);
	if (!roots || is_root())
		return 0;
	if (place_of(dentry, roots) != RUN)
		return 0;
	if (dentry->d_parent && same_dir(dentry->d_parent->d_inode, &roots->run) &&
	    is_ssh_socket(dentry))
		return 0;
	if (current_is_vaultkeeper())
		return 0;
	return deny();
}

// Attach, /proc/<pid>/mem, process_vm_readv and pidfd_getfd. Read-mode access (/proc/<pid>/root
// for the portal's app check, environ) is left to the daemon's non-dumpable flag.
SEC("lsm/ptrace_access_check")
int BPF_PROG(vk_ptrace_access_check, struct task_struct *child, unsigned int mode)
{
	if (!(mode & PTRACE_MODE_ATTACH) || is_root())
		return 0;
	if (!known_vaultkeeper(child))
		return 0;
	// Cached only, also for the caller: measuring takes its alloc_lock, and two Vaultkeeper
	// processes checking each other would take the two locks in opposite orders.
	if (known_vaultkeeper(bpf_get_current_task_btf()))
		return 0;
	return deny();
}

#define SYSTEMD_PATH "/usr/lib/systemd/systemd"
#define SYSTEMD_LEN sizeof(SYSTEMD_PATH)

// The user's service manager (`systemctl --user stop`, logout) may signal Vaultkeeper.
static __always_inline bool is_user_manager(struct task_struct *task)
{
	char path[SYSTEMD_LEN + 8] = {};
	static const char want[SYSTEMD_LEN] = SYSTEMD_PATH;

	if (task->real_parent->tgid != 1)
		return false;
	struct file *exe = bpf_get_task_exe_file(task);
	if (!exe)
		return false;
	int len = bpf_path_d_path(&exe->f_path, path, sizeof(path));
	bpf_put_file(exe);
	if (len != SYSTEMD_LEN)
		return false;
	for (int i = 0; i < SYSTEMD_LEN; i++)
		if (path[i] != want[i])
			return false;
	return true;
}

// Signals from other programs of the user; kernel-generated ones (Ctrl+C, the OOM killer) never
// reach this hook. Availability only: no signal reveals a secret.
SEC("lsm/task_kill")
int BPF_PROG(vk_task_kill, struct task_struct *p, struct kernel_siginfo *info, int sig,
	     const struct cred *cred)
{
	// `cred` is not NULL for ordinary kill() on current kernels, so it cannot single out the
	// USB async-I/O path; Vaultkeeper does not use usbfs, so that path needs no exception.
	if (is_root() || !known_vaultkeeper(p))
		return 0;
	struct task_struct *current = bpf_get_current_task_btf();
	if (is_vaultkeeper(current) || is_user_manager(current))
		return 0;
	return deny();
}

// prlimit on Vaultkeeper, for example raising RLIMIT_CORE before a crash.
SEC("lsm/task_setrlimit")
int BPF_PROG(vk_task_setrlimit, struct task_struct *p, unsigned int resource,
	     struct rlimit *new_rlim)
{
	if (is_root() || !known_vaultkeeper(p))
		return 0;
	// do_prlimit holds the target's alloc_lock here: cached verdicts only (see ptrace above).
	if (known_vaultkeeper(bpf_get_current_task_btf()))
		return 0;
	return deny();
}

// The verdict at exec: the new executable is enrolled, and nobody traces the task or answers its
// syscalls.
SEC("lsm/bprm_committed_creds")
int BPF_PROG(vk_bprm_committed_creds, const struct linux_binprm *bprm)
{
	struct task_struct *task = bpf_get_current_task_btf();
	struct verdict *v = verdict_of(task);
	if (!v)
		return 0;
	v->state = measure(task) ? VERDICT_TRUSTED : VERDICT_UNTRUSTED;
	v->generation = generation();
	return 0;
}

// A new thread or child starts with its creator's verdict.
SEC("lsm/task_alloc")
int BPF_PROG(vk_task_alloc, struct task_struct *task, unsigned long clone_flags)
{
	struct verdict *parent = bpf_task_storage_get(&verdicts, bpf_get_current_task_btf(), 0, 0);
	if (!parent || parent->state == VERDICT_UNKNOWN)
		return 0;
	struct verdict *child = verdict_of(task);
	if (child) {
		child->state = parent->state;
		child->generation = parent->generation;
	}
	return 0;
}

// Executable code a Vaultkeeper task may map: enrolled files, and files of root that only root
// can change (not on FUSE, which can claim any owner). This refuses LD_PRELOAD, LD_AUDIT and
// LD_LIBRARY_PATH libraries and user-installed GPU or Vulkan layers. Anonymous executable memory
// (Mesa's JIT) stays allowed.
static __always_inline bool root_code(struct inode *inode)
{
	return inode->i_uid.val == 0 && !(inode->i_mode & (S_IWGRP | S_IWOTH)) &&
	       inode->i_sb->s_magic != FUSE_SUPER_MAGIC;
}

// `enrolled_ok`: the file may be measured (a trusted pointer); mprotect's vm_file is not, and
// only root's code may gain exec there (the loader maps Vaultkeeper's own segments with mmap).
static __always_inline int code_gate(struct file *file, bool enrolled_ok)
{
	if (!file)
		return 0;
	struct task_struct *task = bpf_get_current_task_btf();
	if (!is_vaultkeeper(task))
		return 0;
	if (root_code(file->f_inode))
		return 0;
	if (enrolled_ok && file_enrolled(file))
		return 0;
	// The mapping is refused, so the code never runs and the task stays trusted: a refused
	// preload or a user-installed Vulkan layer must not cost the UI its connection.
	return deny();
}

SEC("lsm/mmap_file")
int BPF_PROG(vk_mmap_file, struct file *file, unsigned long reqprot, unsigned long prot,
	     unsigned long flags)
{
	if (!(prot & PROT_EXEC))
		return 0;
	return code_gate(file, true);
}

SEC("lsm/file_mprotect")
int BPF_PROG(vk_file_mprotect, struct vm_area_struct *vma, unsigned long reqprot,
	     unsigned long prot)
{
	if (!(prot & PROT_EXEC) || (vma->vm_flags & VM_EXEC))
		return 0;
	return code_gate(vma->vm_file, false);
}
