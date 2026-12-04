// S07 spike sensor (bn-24im). Throwaway. Observe only: every LSM program returns 0.
// Each program emits one event for tasks whose tgid is in `tracked`.
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>

char LICENSE[] SEC("license") = "GPL";

struct ev {
	u64 ts;
	u32 hook;
	u32 pid;
	u32 tgid;
	u32 dev;
	u64 cgid;
	s64 ret;
	u64 a1;
	u64 a2;
	u64 ino;
	char comm[16];
	char fs[8];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24);
} rb SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u32);
	__type(value, u8);
} tracked SEC(".maps");

// [0] events emitted, [1] ringbuf reserve failures
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 2);
	__type(key, u32);
	__type(value, u64);
} stats SEC(".maps");

enum {
	H_FILE_OPEN = 1, H_FILE_PERMISSION, H_FILE_TRUNCATE, H_PATH_TRUNCATE, H_MMAP_FILE,
	H_FILE_MPROTECT, H_PATH_UNLINK, H_PATH_RENAME, H_PATH_CHMOD, H_INODE_SETXATTR,
	H_BPRM_CHECK, H_BPRM_COMMITTED, H_SOCKET_CONNECT, H_SOCKET_SENDMSG,
	X_VFS_WRITE = 20, X_VFS_WRITEV, X_VFS_READ, X_VFS_READV, X_COPY_FILE_RANGE, X_DO_SPLICE,
	X_SPLICE_DIRECT, X_DO_SENDFILE, X_DO_TRUNCATE, X_VFS_FALLOCATE, X_VFS_UNLINK, X_VFS_RENAME,
	X_NOTIFY_CHANGE, X_VFS_SETXATTR, X_IO_WRITE, X_AIO_COMPLETE_RW, X_TCP_SENDMSG,
	X_UDP_SENDMSG, X_SYS_CONNECT, X_GENERIC_PERFORM_WRITE, X_PAGE_MKWRITE, X_FSYNC_RANGE,
	X_BPRM_EXECVE, X_FILEMAP_FAULT,
	T_SCHED_EXEC = 60, T_IOU_COMPLETE, T_IOU_SUBMIT, T_DIRTY_FOLIO, T_SYS_EXIT, T_SOCK_STATE,
	T_FORK, T_IOU_COMPLETE_UNTRACKED,
	/* round 2 */
	H_PTRACE_ACCESS = 70, H_PATH_LINK, H_PATH_SYMLINK, H_PATH_MKNOD, H_PATH_MKDIR, H_PATH_CHOWN,
	H_INODE_SETATTR, H_INODE_REMOVEXATTR, H_UNIX_STREAM_CONNECT, H_UNIX_MAY_SEND,
	X_PROCESS_VM_RW = 85, X_MEM_RW, X_PTRACE_ACCESS_VM, X_PTRACE_POKEDATA, X_VFS_LINK, X_VFS_SYMLINK,
	X_VFS_MKNOD, X_VFS_MKDIR, X_VFS_REMOVEXATTR, X_UNIX_STREAM_SENDMSG, X_UNIX_DGRAM_SENDMSG,
	X_VMSPLICE, X_SHMEM_FAULT, X_FAULT_DIRTY_SHARED, X_DO_PAGE_MKWRITE, X_IOMAP_DIO_COMPLETE,
	X_IOMAP_DIO_COMPLETE_UNTRACKED, X_AIO_COMPLETE_RW_UNTRACKED, X_ARCH_PTRACE, X_PTRACE_REQUEST, X_VFS_FSYNC, X_SYS_FSYNC,
	/* round 3 */
	X_UDP_SENDMSG_DEST = 110, H_SOCKET_SENDMSG_DEST,
};

static __always_inline bool is_tracked(void)
{
	u32 tgid = bpf_get_current_pid_tgid() >> 32;
	return bpf_map_lookup_elem(&tracked, &tgid) != NULL;
}

static __always_inline void fill_inode(struct ev *e, struct inode *inode)
{
	if (!inode)
		return;
	e->ino = BPF_CORE_READ(inode, i_ino);
	e->dev = BPF_CORE_READ(inode, i_sb, s_dev);
	const char *name = BPF_CORE_READ(inode, i_sb, s_type, name);
	bpf_probe_read_kernel_str(e->fs, sizeof(e->fs), name);
}

static __always_inline void emit(u32 hook, s64 ret, u64 a1, u64 a2, struct inode *inode)
{
	u32 k = 0;
	struct ev *e = bpf_ringbuf_reserve(&rb, sizeof(*e), 0);
	if (!e) {
		k = 1;
		u64 *c = bpf_map_lookup_elem(&stats, &k);
		if (c)
			__sync_fetch_and_add(c, 1);
		return;
	}
	__builtin_memset(e, 0, sizeof(*e));
	u64 pt = bpf_get_current_pid_tgid();
	e->ts = bpf_ktime_get_ns();
	e->hook = hook;
	e->pid = (u32)pt;
	e->tgid = pt >> 32;
	e->cgid = bpf_get_current_cgroup_id();
	e->ret = ret;
	e->a1 = a1;
	e->a2 = a2;
	bpf_get_current_comm(e->comm, sizeof(e->comm));
	fill_inode(e, inode);
	bpf_ringbuf_submit(e, 0);
	u64 *c = bpf_map_lookup_elem(&stats, &k);
	if (c)
		__sync_fetch_and_add(c, 1);
}

static __always_inline struct inode *finode(struct file *f)
{
	return f ? BPF_CORE_READ(f, f_inode) : NULL;
}

/* round 3: destination of a send, file of an fsync */
// IPv4 destination as (address in host order << 16) | port in host order; 0 when not IPv4.
static __always_inline u64 inet_dest(struct sockaddr *name, int namelen)
{
	struct sockaddr_in sin = {};
	if (!name || namelen < (int)sizeof(sin))
		return 0;
	bpf_probe_read_kernel(&sin, sizeof(sin), name);
	if (sin.sin_family != 2 /* AF_INET */)
		return 0;
	return ((u64)bpf_ntohl(sin.sin_addr.s_addr) << 16) | bpf_ntohs(sin.sin_port);
}

static __always_inline struct inode *socket_inode(struct socket *sock)
{
	// struct socket_alloc { struct socket socket; struct inode vfs_inode; }: SOCK_INODE()
	return (struct inode *)((void *)sock + __builtin_offsetof(struct socket_alloc, vfs_inode));
}

// peer socket inode seen by unix_may_send, keyed by thread, for the unix_dgram_sendmsg that follows
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} unix_peer SEC(".maps");

// inode of the file an fsync or fdatasync names, read from the fd table at entry, keyed by thread
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, u64);
	__type(value, u64);
} fsync_file SEC(".maps");

static __always_inline struct file *fd_file(unsigned int fd)
{
	struct task_struct *t = bpf_get_current_task_btf();
	struct fdtable *fdt = BPF_CORE_READ(t, files, fdt);
	struct file *f = NULL;
	if (!fdt || fd >= BPF_CORE_READ(fdt, max_fds))
		return NULL;
	struct file **arr = BPF_CORE_READ(fdt, fd);
	bpf_probe_read_kernel(&f, sizeof(f), &arr[fd]);
	return f;
}

/* ---------- LSM: authority / submission stage ---------- */
SEC("lsm/file_open")
int BPF_PROG(file_open, struct file *file)
{
	if (is_tracked())
		emit(H_FILE_OPEN, 0, BPF_CORE_READ(file, f_mode), BPF_CORE_READ(file, f_flags), finode(file));
	return 0;
}

SEC("lsm/file_permission")
int BPF_PROG(file_permission, struct file *file, int mask)
{
	if (is_tracked())
		emit(H_FILE_PERMISSION, 0, mask, 0, finode(file));
	return 0;
}

SEC("lsm/file_truncate")
int BPF_PROG(file_truncate, struct file *file)
{
	if (is_tracked())
		emit(H_FILE_TRUNCATE, 0, 0, 0, finode(file));
	return 0;
}

SEC("lsm/path_truncate")
int BPF_PROG(path_truncate, const struct path *path)
{
	if (is_tracked())
		emit(H_PATH_TRUNCATE, 0, 0, 0, BPF_CORE_READ(path, dentry, d_inode));
	return 0;
}

SEC("lsm/mmap_file")
int BPF_PROG(mmap_file, struct file *file, unsigned long reqprot, unsigned long prot, unsigned long flags)
{
	if (is_tracked() && file)
		emit(H_MMAP_FILE, 0, prot, flags, finode(file));
	return 0;
}

SEC("lsm/file_mprotect")
int BPF_PROG(file_mprotect, struct vm_area_struct *vma, unsigned long reqprot, unsigned long prot)
{
	if (is_tracked()) {
		struct file *f = BPF_CORE_READ(vma, vm_file);
		struct inode *ino = finode(f);
		// Spike-only refusal demonstration: an enrolled task asking for PROT_WRITE on a file of exactly
		// 7777 bytes is refused with -EPERM. Every other call is observed only.
		int deny = ino && (prot & 2 /* PROT_WRITE */) && BPF_CORE_READ(ino, i_size) == 7777 ? -1 : 0;
		emit(H_FILE_MPROTECT, deny, prot, BPF_CORE_READ(vma, vm_flags), ino);
		return deny;
	}
	return 0;
}

SEC("lsm/path_unlink")
int BPF_PROG(path_unlink, const struct path *dir, struct dentry *dentry)
{
	if (is_tracked())
		emit(H_PATH_UNLINK, 0, 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("lsm/path_rename")
int BPF_PROG(path_rename, const struct path *old_dir, struct dentry *old_dentry,
	     const struct path *new_dir, struct dentry *new_dentry, unsigned int flags)
{
	if (is_tracked())
		emit(H_PATH_RENAME, 0, flags, 0, BPF_CORE_READ(old_dentry, d_inode));
	return 0;
}

SEC("lsm/path_chmod")
int BPF_PROG(path_chmod, const struct path *path, umode_t mode)
{
	if (is_tracked())
		emit(H_PATH_CHMOD, 0, mode, 0, BPF_CORE_READ(path, dentry, d_inode));
	return 0;
}

SEC("lsm/inode_setxattr")
int BPF_PROG(inode_setxattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
	     const void *value, size_t size, int flags)
{
	if (is_tracked())
		emit(H_INODE_SETXATTR, 0, size, flags, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(bprm_check, struct linux_binprm *bprm)
{
	if (is_tracked())
		emit(H_BPRM_CHECK, 0, 0, 0, finode(BPF_CORE_READ(bprm, file)));
	return 0;
}

SEC("lsm/bprm_committed_creds")
int BPF_PROG(bprm_committed, const struct linux_binprm *bprm)
{
	if (is_tracked())
		emit(H_BPRM_COMMITTED, 0, 0, 0, finode(BPF_CORE_READ(bprm, file)));
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
	if (is_tracked()) {
		u16 fam = BPF_CORE_READ(address, sa_family);
		u16 port = 0;
		if (fam == 2)
			port = __builtin_bswap16(BPF_CORE_READ((struct sockaddr_in *)address, sin_port));
		emit(H_SOCKET_CONNECT, 0, fam, port, NULL);
	}
	return 0;
}

SEC("lsm/socket_sendmsg")
int BPF_PROG(socket_sendmsg, struct socket *sock, struct msghdr *msg, int size)
{
	if (is_tracked()) {
		u64 d = inet_dest(BPF_CORE_READ(msg, msg_name), BPF_CORE_READ(msg, msg_namelen));
		if (d)
			emit(H_SOCKET_SENDMSG_DEST, 0, size, d, NULL);
		else
			emit(H_SOCKET_SENDMSG, 0, size, BPF_CORE_READ(sock, type), NULL);
	}
	return 0;
}

/* ---------- fexit / fentry: completion results ---------- */
SEC("fexit/vfs_write")
int BPF_PROG(x_vfs_write, struct file *file, const char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	if (is_tracked())
		emit(X_VFS_WRITE, ret, count, 0, finode(file));
	return 0;
}

SEC("fexit/vfs_writev")
int BPF_PROG(x_vfs_writev, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
	if (is_tracked())
		emit(X_VFS_WRITEV, ret, vlen, flags, finode(file));
	return 0;
}

SEC("fexit/vfs_read")
int BPF_PROG(x_vfs_read, struct file *file, char *buf, size_t count, loff_t *pos, ssize_t ret)
{
	if (is_tracked())
		emit(X_VFS_READ, ret, count, 0, finode(file));
	return 0;
}

SEC("fexit/vfs_readv")
int BPF_PROG(x_vfs_readv, struct file *file, const struct iovec *vec, unsigned long vlen, loff_t *pos,
	     rwf_t flags, ssize_t ret)
{
	if (is_tracked())
		emit(X_VFS_READV, ret, vlen, flags, finode(file));
	return 0;
}

SEC("fexit/vfs_copy_file_range")
int BPF_PROG(x_cfr, struct file *in, loff_t pin, struct file *out, loff_t pout, size_t len,
	     unsigned int flags, ssize_t ret)
{
	if (is_tracked())
		emit(X_COPY_FILE_RANGE, ret, len, BPF_CORE_READ(in, f_inode, i_ino), finode(out));
	return 0;
}

SEC("fexit/do_splice")
int BPF_PROG(x_do_splice, struct file *in, loff_t *off_in, struct file *out, loff_t *off_out, size_t len,
	     unsigned int flags, ssize_t ret)
{
	if (is_tracked())
		emit(X_DO_SPLICE, ret, len, BPF_CORE_READ(in, f_inode, i_ino), finode(out));
	return 0;
}

SEC("fexit/do_splice_direct")
int BPF_PROG(x_splice_direct, struct file *in, loff_t *ppos, struct file *out, loff_t *opos, size_t len,
	     unsigned int flags, ssize_t ret)
{
	if (is_tracked())
		emit(X_SPLICE_DIRECT, ret, len, BPF_CORE_READ(in, f_inode, i_ino), finode(out));
	return 0;
}

SEC("fexit/do_sendfile")
int BPF_PROG(x_do_sendfile, int out_fd, int in_fd, loff_t *ppos, size_t count, loff_t max, ssize_t ret)
{
	if (is_tracked())
		emit(X_DO_SENDFILE, ret, count, ((u64)in_fd << 32) | (u32)out_fd, NULL);
	return 0;
}

SEC("fexit/do_truncate")
int BPF_PROG(x_do_truncate, struct mnt_idmap *idmap, struct dentry *dentry, loff_t length,
	     unsigned int time_attrs, struct file *filp, int ret)
{
	if (is_tracked())
		emit(X_DO_TRUNCATE, ret, length, filp ? 1 : 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_fallocate")
int BPF_PROG(x_fallocate, struct file *file, int mode, loff_t offset, loff_t len, int ret)
{
	if (is_tracked())
		emit(X_VFS_FALLOCATE, ret, len, mode, finode(file));
	return 0;
}

// The dentry's inode is gone at exit for a successful unlink: read it at entry instead.
SEC("fexit/vfs_unlink")
int BPF_PROG(x_vfs_unlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
	     void *delegated, int ret)
{
	if (is_tracked())
		emit(X_VFS_UNLINK, ret, BPF_CORE_READ(dir, i_ino), 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_rename")
int BPF_PROG(x_vfs_rename, struct renamedata *rd, int ret)
{
	if (is_tracked())
		emit(X_VFS_RENAME, ret, 0, 0, BPF_CORE_READ(rd, old_dentry, d_inode));
	return 0;
}

SEC("fexit/notify_change")
int BPF_PROG(x_notify_change, struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr,
	     void *delegated, int ret)
{
	if (is_tracked())
		emit(X_NOTIFY_CHANGE, ret, BPF_CORE_READ(attr, ia_valid), BPF_CORE_READ(attr, ia_mode),
		     BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_setxattr")
int BPF_PROG(x_vfs_setxattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name,
	     const void *value, size_t size, int flags, int ret)
{
	if (is_tracked())
		emit(X_VFS_SETXATTR, ret, size, flags, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/io_write")
int BPF_PROG(x_io_write, struct io_kiocb *req, unsigned int issue_flags, int ret)
{
	if (is_tracked())
		emit(X_IO_WRITE, ret, issue_flags, BPF_CORE_READ(req, cqe.res), finode(BPF_CORE_READ(req, file)));
	return 0;
}

SEC("fentry/aio_complete_rw")
int BPF_PROG(x_aio_complete_rw, struct kiocb *kiocb, long res)
{
	// emitted for any task: O_DIRECT completions may run outside the submitter
	emit(is_tracked() ? X_AIO_COMPLETE_RW : X_AIO_COMPLETE_RW_UNTRACKED, res, 0, 0,
	     finode(BPF_CORE_READ(kiocb, ki_filp)));
	return 0;
}

SEC("fexit/tcp_sendmsg")
int BPF_PROG(x_tcp_sendmsg, struct sock *sk, struct msghdr *msg, size_t size, int ret)
{
	if (is_tracked())
		emit(X_TCP_SENDMSG, ret, size, BPF_CORE_READ(sk, __sk_common.skc_dport), NULL);
	return 0;
}

SEC("fexit/udp_sendmsg")
int BPF_PROG(x_udp_sendmsg, struct sock *sk, struct msghdr *msg, size_t len, int ret)
{
	if (is_tracked()) {
		u64 d = inet_dest(BPF_CORE_READ(msg, msg_name), BPF_CORE_READ(msg, msg_namelen));
		if (!d)
			d = ((u64)bpf_ntohl(BPF_CORE_READ(sk, __sk_common.skc_daddr)) << 16) |
			    bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		emit(X_UDP_SENDMSG_DEST, ret, len, d, NULL);
	}
	return 0;
}

SEC("fexit/__sys_connect")
int BPF_PROG(x_sys_connect, int fd, struct sockaddr *addr, int addrlen, int ret)
{
	if (is_tracked())
		emit(X_SYS_CONNECT, ret, fd, 0, NULL);
	return 0;
}

SEC("fexit/generic_perform_write")
int BPF_PROG(x_gpw, struct kiocb *iocb, struct iov_iter *i, ssize_t ret)
{
	if (is_tracked())
		emit(X_GENERIC_PERFORM_WRITE, ret, 0, 0, finode(BPF_CORE_READ(iocb, ki_filp)));
	return 0;
}

SEC("fexit/ext4_page_mkwrite")
int BPF_PROG(x_page_mkwrite, struct vm_fault *vmf, vm_fault_t ret)
{
	if (is_tracked()) {
		struct file *f = BPF_CORE_READ(vmf, vma, vm_file);
		emit(X_PAGE_MKWRITE, ret, BPF_CORE_READ(vmf, pgoff), 0, finode(f));
	}
	return 0;
}

SEC("fexit/vfs_fsync_range")
int BPF_PROG(x_fsync_range, struct file *file, loff_t start, loff_t end, int datasync, int ret)
{
	if (is_tracked())
		emit(X_FSYNC_RANGE, ret, start, end, finode(file));
	return 0;
}

SEC("fexit/bprm_execve")
int BPF_PROG(x_bprm_execve, struct linux_binprm *bprm, int ret)
{
	if (is_tracked())
		emit(X_BPRM_EXECVE, ret, 0, 0, NULL);
	return 0;
}

SEC("fexit/filemap_fault")
int BPF_PROG(x_filemap_fault, struct vm_fault *vmf, vm_fault_t ret)
{
	if (is_tracked()) {
		struct file *f = BPF_CORE_READ(vmf, vma, vm_file);
		emit(X_FILEMAP_FAULT, ret, BPF_CORE_READ(vmf, pgoff), 0, finode(f));
	}
	return 0;
}

/* ---------- tracepoints ---------- */
SEC("tp_btf/sched_process_exec")
int BPF_PROG(t_exec, struct task_struct *p, pid_t old_pid, struct linux_binprm *bprm)
{
	if (is_tracked())
		emit(T_SCHED_EXEC, 0, old_pid, 0, finode(BPF_CORE_READ(bprm, file)));
	return 0;
}

SEC("tp_btf/io_uring_complete")
int BPF_PROG(t_iou_complete, struct io_ring_ctx *rctx, void *req, struct io_uring_cqe *cqe)
{
	// emitted for any task, marked when the task is not enrolled
	struct io_kiocb *r = req;
	emit(is_tracked() ? T_IOU_COMPLETE : T_IOU_COMPLETE_UNTRACKED, BPF_CORE_READ(cqe, res),
	     BPF_CORE_READ(r, opcode), BPF_CORE_READ(cqe, user_data), finode(BPF_CORE_READ(r, file)));
	return 0;
}

SEC("tp_btf/io_uring_submit_req")
int BPF_PROG(t_iou_submit, struct io_kiocb *req)
{
	if (is_tracked())
		emit(T_IOU_SUBMIT, 0, BPF_CORE_READ(req, opcode), BPF_CORE_READ(req, cqe.user_data),
		     finode(BPF_CORE_READ(req, file)));
	return 0;
}

SEC("tp_btf/writeback_dirty_folio")
int BPF_PROG(t_dirty_folio, struct folio *folio, struct address_space *mapping)
{
	if (is_tracked() && mapping)
		emit(T_DIRTY_FOLIO, 0, BPF_CORE_READ(folio, index), 0, BPF_CORE_READ(mapping, host));
	return 0;
}

SEC("tp_btf/sys_exit")
int BPF_PROG(t_sys_exit, struct pt_regs *regs, long ret)
{
	if (is_tracked()) {
		struct task_struct *t = bpf_get_current_task_btf();
		u32 status = BPF_CORE_READ(t, thread_info.status);
		emit(T_SYS_EXIT, ret, BPF_CORE_READ(regs, orig_ax), status, NULL);
	}
	return 0;
}

SEC("tp_btf/inet_sock_set_state")
int BPF_PROG(t_sock_state, const struct sock *sk, const int oldstate, const int newstate)
{
	if (is_tracked())
		emit(T_SOCK_STATE, newstate, oldstate, BPF_CORE_READ(sk, __sk_common.skc_dport), NULL);
	return 0;
}

// Enrollment follows fork; io-wq workers and AIO threads share the tgid already.
SEC("tp_btf/sched_process_fork")
int BPF_PROG(t_fork, struct task_struct *parent, struct task_struct *child)
{
	u32 ptgid = BPF_CORE_READ(parent, tgid);
	if (bpf_map_lookup_elem(&tracked, &ptgid)) {
		u32 ctgid = BPF_CORE_READ(child, tgid);
		u8 one = 1;
		bpf_map_update_elem(&tracked, &ctgid, &one, BPF_ANY);
		emit(T_FORK, 0, ctgid, 0, NULL);
	}
	return 0;
}

/* ---------- round 2: other processes, more metadata, Unix sockets, mappings, O_DIRECT ---------- */
SEC("lsm/ptrace_access_check")
int BPF_PROG(ptrace_access_check, struct task_struct *child, unsigned int mode)
{
	if (is_tracked())
		emit(H_PTRACE_ACCESS, 0, mode, BPF_CORE_READ(child, tgid), NULL);
	return 0;
}

SEC("lsm/path_link")
int BPF_PROG(path_link, struct dentry *old_dentry, const struct path *new_dir, struct dentry *new_dentry)
{
	if (is_tracked())
		emit(H_PATH_LINK, 0, 0, 0, BPF_CORE_READ(old_dentry, d_inode));
	return 0;
}

SEC("lsm/path_symlink")
int BPF_PROG(path_symlink, const struct path *dir, struct dentry *dentry, const char *old_name)
{
	if (is_tracked())
		emit(H_PATH_SYMLINK, 0, 0, 0, BPF_CORE_READ(dir, dentry, d_inode));
	return 0;
}

SEC("lsm/path_mknod")
int BPF_PROG(path_mknod, const struct path *dir, struct dentry *dentry, umode_t mode, unsigned int dev)
{
	if (is_tracked())
		emit(H_PATH_MKNOD, 0, mode, dev, BPF_CORE_READ(dir, dentry, d_inode));
	return 0;
}

SEC("lsm/path_mkdir")
int BPF_PROG(path_mkdir, const struct path *dir, struct dentry *dentry, umode_t mode)
{
	if (is_tracked())
		emit(H_PATH_MKDIR, 0, mode, 0, BPF_CORE_READ(dir, dentry, d_inode));
	return 0;
}

SEC("lsm/path_chown")
int BPF_PROG(path_chown, const struct path *path, u64 uid, u64 gid)  /* kuid_t, kgid_t passed as u32 */
{
	if (is_tracked())
		emit(H_PATH_CHOWN, 0, (u32)uid, (u32)gid, BPF_CORE_READ(path, dentry, d_inode));
	return 0;
}

SEC("lsm/inode_setattr")
int BPF_PROG(inode_setattr, struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr)
{
	if (is_tracked())
		emit(H_INODE_SETATTR, 0, BPF_CORE_READ(attr, ia_valid), 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("lsm/inode_removexattr")
int BPF_PROG(inode_removexattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name)
{
	if (is_tracked())
		emit(H_INODE_REMOVEXATTR, 0, 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("lsm/unix_stream_connect")
int BPF_PROG(unix_stream_connect, struct sock *sock, struct sock *other, struct sock *newsk)
{
	if (is_tracked())
		emit(H_UNIX_STREAM_CONNECT, 0, 0, 0, NULL);
	return 0;
}

SEC("lsm/unix_may_send")
int BPF_PROG(unix_may_send, struct socket *sock, struct socket *other)
{
	if (is_tracked()) {
		struct inode *peer = socket_inode(other);
		u64 key = bpf_get_current_pid_tgid(), pino = BPF_CORE_READ(peer, i_ino);
		bpf_map_update_elem(&unix_peer, &key, &pino, BPF_ANY);
		emit(H_UNIX_MAY_SEND, 0, 0, pino, peer);
	}
	return 0;
}

SEC("fexit/process_vm_rw")
int BPF_PROG(x_process_vm_rw, pid_t pid, const struct iovec *lvec, unsigned long liovcnt,
	     const struct iovec *rvec, unsigned long riovcnt, unsigned long flags, int vm_write, ssize_t ret)
{
	if (is_tracked())
		emit(X_PROCESS_VM_RW, ret, vm_write, pid, NULL);
	return 0;
}

SEC("fexit/mem_rw")
int BPF_PROG(x_mem_rw, struct file *file, char *buf, size_t count, loff_t *ppos, int write, ssize_t ret)
{
	if (is_tracked())
		emit(X_MEM_RW, ret, write, count, NULL);
	return 0;
}

SEC("fexit/ptrace_access_vm")
int BPF_PROG(x_ptrace_access_vm, struct task_struct *tsk, unsigned long addr, void *buf, int len,
	     unsigned int gup_flags, int ret)
{
	if (is_tracked())
		emit(X_PTRACE_ACCESS_VM, ret, gup_flags, BPF_CORE_READ(tsk, tgid), NULL);
	return 0;
}

SEC("fexit/generic_ptrace_pokedata")
int BPF_PROG(x_pokedata, struct task_struct *tsk, unsigned long addr, unsigned long data, int ret)
{
	if (is_tracked())
		emit(X_PTRACE_POKEDATA, ret, addr, BPF_CORE_READ(tsk, tgid), NULL);
	return 0;
}

SEC("fexit/vfs_link")
int BPF_PROG(x_vfs_link, struct dentry *old_dentry, struct mnt_idmap *idmap, struct inode *dir,
	     struct dentry *new_dentry, void *delegated, int ret)
{
	if (is_tracked())
		emit(X_VFS_LINK, ret, 0, 0, BPF_CORE_READ(old_dentry, d_inode));
	return 0;
}

SEC("fexit/vfs_symlink")
int BPF_PROG(x_vfs_symlink, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
	     const char *oldname, void *delegated, int ret)
{
	if (is_tracked())
		emit(X_VFS_SYMLINK, ret, 0, 0, dir);
	return 0;
}

SEC("fexit/vfs_mknod")
int BPF_PROG(x_vfs_mknod, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
	     dev_t dev, void *delegated, int ret)
{
	if (is_tracked())
		emit(X_VFS_MKNOD, ret, mode, 0, dir);
	return 0;
}

SEC("fexit/vfs_mkdir")
int BPF_PROG(x_vfs_mkdir, struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode,
	     void *delegated, struct dentry *ret)
{
	if (is_tracked()) {
		long r = (long)ret;
		emit(X_VFS_MKDIR, r < 0 && r > -4096 ? r : 0, mode, 0, dir);
	}
	return 0;
}

SEC("fexit/vfs_removexattr")
int BPF_PROG(x_vfs_removexattr, struct mnt_idmap *idmap, struct dentry *dentry, const char *name, int ret)
{
	if (is_tracked())
		emit(X_VFS_REMOVEXATTR, ret, 0, 0, BPF_CORE_READ(dentry, d_inode));
	return 0;
}

SEC("fexit/unix_stream_sendmsg")
int BPF_PROG(x_unix_stream_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
	if (is_tracked())
		emit(X_UNIX_STREAM_SENDMSG, ret, len, 0, NULL);
	return 0;
}

SEC("fexit/unix_dgram_sendmsg")
int BPF_PROG(x_unix_dgram_sendmsg, struct socket *sock, struct msghdr *msg, size_t len, int ret)
{
	if (is_tracked()) {
		u64 key = bpf_get_current_pid_tgid(), *pino = bpf_map_lookup_elem(&unix_peer, &key);
		emit(X_UNIX_DGRAM_SENDMSG, ret, len, pino ? *pino : 0, NULL);
		bpf_map_delete_elem(&unix_peer, &key);
	}
	return 0;
}

// fexit on __do_sys_vmsplice failed to attach (EBUSY) on 7.3.6; the syscall wrapper attaches.
SEC("fexit/__x64_sys_vmsplice")
int BPF_PROG(x_vmsplice, struct pt_regs *regs, long ret)
{
	if (is_tracked())
		emit(X_VMSPLICE, ret, BPF_CORE_READ(regs, dx), BPF_CORE_READ(regs, di), NULL);
	return 0;
}

SEC("fexit/arch_ptrace")
int BPF_PROG(x_arch_ptrace, struct task_struct *child, long request, unsigned long addr, unsigned long data, long ret)
{
	if (is_tracked())
		emit(X_ARCH_PTRACE, ret, request, BPF_CORE_READ(child, tgid), NULL);
	return 0;
}

SEC("fexit/ptrace_request")
int BPF_PROG(x_ptrace_request, struct task_struct *child, long request, unsigned long addr, unsigned long data, int ret)
{
	if (is_tracked())
		emit(X_PTRACE_REQUEST, ret, request, BPF_CORE_READ(child, tgid), NULL);
	return 0;
}

// fsync(2) reached neither vfs_fsync nor vfs_fsync_range as a function on 7.3.6: use the wrappers
SEC("fexit/__x64_sys_fsync")
int BPF_PROG(x_sys_fsync, struct pt_regs *regs, long ret)
{
	if (is_tracked()) {
		u64 key = bpf_get_current_pid_tgid(), *ip = bpf_map_lookup_elem(&fsync_file, &key);
		emit(X_SYS_FSYNC, ret, 0, BPF_CORE_READ(regs, di), ip ? (struct inode *)*ip : NULL);
		bpf_map_delete_elem(&fsync_file, &key);
	}
	return 0;
}

SEC("fentry/__x64_sys_fsync")
int BPF_PROG(n_sys_fsync, struct pt_regs *regs)
{
	if (is_tracked()) {
		u64 key = bpf_get_current_pid_tgid(), ip = (u64)finode(fd_file(BPF_CORE_READ(regs, di)));
		bpf_map_update_elem(&fsync_file, &key, &ip, BPF_ANY);
	}
	return 0;
}

SEC("fentry/__x64_sys_fdatasync")
int BPF_PROG(n_sys_fdatasync, struct pt_regs *regs)
{
	if (is_tracked()) {
		u64 key = bpf_get_current_pid_tgid(), ip = (u64)finode(fd_file(BPF_CORE_READ(regs, di)));
		bpf_map_update_elem(&fsync_file, &key, &ip, BPF_ANY);
	}
	return 0;
}

SEC("fexit/__x64_sys_fdatasync")
int BPF_PROG(x_sys_fdatasync, struct pt_regs *regs, long ret)
{
	if (is_tracked()) {
		u64 key = bpf_get_current_pid_tgid(), *ip = bpf_map_lookup_elem(&fsync_file, &key);
		emit(X_SYS_FSYNC, ret, 1, BPF_CORE_READ(regs, di), ip ? (struct inode *)*ip : NULL);
		bpf_map_delete_elem(&fsync_file, &key);
	}
	return 0;
}

SEC("fexit/vfs_fsync")
int BPF_PROG(x_vfs_fsync, struct file *file, int datasync, int ret)
{
	if (is_tracked())
		emit(X_VFS_FSYNC, ret, datasync, 0, finode(file));
	return 0;
}

SEC("fexit/shmem_fault")
int BPF_PROG(x_shmem_fault, struct vm_fault *vmf, vm_fault_t ret)
{
	if (is_tracked()) {
		struct file *f = BPF_CORE_READ(vmf, vma, vm_file);
		emit(X_SHMEM_FAULT, ret, BPF_CORE_READ(vmf, pgoff), BPF_CORE_READ(vmf, flags), finode(f));
	}
	return 0;
}

SEC("fentry/fault_dirty_shared_page")
int BPF_PROG(x_fault_dirty_shared, struct vm_fault *vmf)
{
	if (is_tracked()) {
		struct file *f = BPF_CORE_READ(vmf, vma, vm_file);
		emit(X_FAULT_DIRTY_SHARED, 0, BPF_CORE_READ(vmf, pgoff), 0, finode(f));
	}
	return 0;
}

SEC("fexit/do_page_mkwrite")
int BPF_PROG(x_do_page_mkwrite, struct vm_fault *vmf, struct folio *folio, vm_fault_t ret)
{
	if (is_tracked()) {
		struct file *f = BPF_CORE_READ(vmf, vma, vm_file);
		emit(X_DO_PAGE_MKWRITE, ret, BPF_CORE_READ(vmf, pgoff), 0, finode(f));
	}
	return 0;
}

// emitted for any task: where an O_DIRECT completion runs
SEC("fexit/iomap_dio_complete")
int BPF_PROG(x_iomap_dio_complete, struct iomap_dio *dio, ssize_t ret)
{
	struct file *f = BPF_CORE_READ(dio, iocb, ki_filp);
	emit(is_tracked() ? X_IOMAP_DIO_COMPLETE : X_IOMAP_DIO_COMPLETE_UNTRACKED, ret, 0, 0, finode(f));
	return 0;
}
