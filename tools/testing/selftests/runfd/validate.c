// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/magic.h>
#include <linux/mount.h>
#include <linux/nsfs.h>
#include <linux/runfd.h>
#include <linux/sched.h>
#include <mqueue.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdnoreturn.h>
#include <sys/prctl.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../kselftest.h"
#include "errata.h"

#ifdef __NR_clone3
static const char *result_name(const char *name, int code)
{
	const char *id = strrchr(name, '.');
	const struct erratum *e;
	unsigned long index;
	static char label[256];
	int len;

	id = id ? id + 1 : name;
	index = strtoul(id, NULL, 16);
	if (!index || index > nr_errata)
		ksft_exit_fail_msg("Missing erratum for %s\n", name);
	e = &errata[index];
	len = snprintf(label, sizeof(label), "%s %s", id, e->title);
	if (len < 0 || (size_t)len >= sizeof(label))
		ksft_exit_fail_msg("Invalid title for %s\n", name);
	if (code == KSFT_FAIL && e->url)
		ksft_print_msg("%s: %s\n", id, e->url);
	return label;
}

/* Decorate the final TAP result, including setup failures and timeouts. */
#define ksft_test_result_code(code, name, ...)				\
	do {								\
		int status = (code);					\
									\
		ksft_test_result_code(status, result_name(name, status), \
				      __VA_ARGS__);			\
	} while (0)
#include "../kselftest_harness.h"
#undef ksft_test_result_code
#include "../filesystems/statmount/statmount.h"
#define INIT_EXIT_STATUS 42
#define INIT_TIMEOUT_MS 5000
#define BOOTSTRAP_TIMEOUT_MS 15000
#define LAUNCH_TIMEOUT_SEC 20

typedef int (*init_fn)(void);

static const char *const manager_paths[] = {
	"/",
	".",
	"/proc/self/ns/user",
	"/proc/self/ns/mnt",
	"/proc/self/ns/pid",
	"/proc/self/ns/pid_for_children",
	"/proc/self/ns/uts",
	"/proc/self/ns/ipc",
	"/proc/self/ns/net",
	"/proc/self/ns/cgroup",
};

struct manager_state {
	struct stat paths[ARRAY_SIZE(manager_paths)];
	uid_t uids[3];
	gid_t gids[3];
};

static void note(const char *msg)
{
	struct iovec iov[] = {
		{ .iov_base = "# ", .iov_len = 2 },
		{ .iov_base = (void *)msg, .iov_len = strlen(msg) },
		{ .iov_base = "\n", .iov_len = 1 },
	};

	writev(STDERR_FILENO, iov, ARRAY_SIZE(iov));
}

static int failed(const char *op)
{
	int err = errno;

	note(op);
	return -err;
}

static bool same_inode(const struct stat *a, const struct stat *b)
{
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

static int save_manager_state(struct manager_state *s)
{
	size_t i;

	if (getresuid(&s->uids[0], &s->uids[1], &s->uids[2]) ||
	    getresgid(&s->gids[0], &s->gids[1], &s->gids[2]))
		return -errno;
	for (i = 0; i < ARRAY_SIZE(manager_paths); i++) {
		if (stat(manager_paths[i], &s->paths[i]))
			return failed(manager_paths[i]);
	}
	return 0;
}

static int become_unprivileged(void)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3];
	size_t i;

	if (geteuid() == 0) {
		if (setgroups(0, NULL) || setresgid(65534, 65534, 65534) ||
		    setresuid(65534, 65534, 65534))
			return -errno;
		if (prctl(PR_SET_DUMPABLE, 1, 0, 0, 0))
			return -errno;
	}
	if (syscall(__NR_capget, &hdr, caps))
		return -errno;
	for (i = 0; i < ARRAY_SIZE(caps); i++) {
		if (caps[i].effective || caps[i].permitted)
			return -EPERM;
	}
	return 0;
}

static void *hold_thread(void *arg)
{
	char byte;
	int fd = *(int *)arg;
	ssize_t n;

	do {
		n = read(fd, &byte, 1);
	} while (n < 0 && errno == EINTR);
	return NULL;
}

static int reap(pid_t pid, int pidfd, int timeout_ms)
{
	struct pollfd pfd = { .fd = pidfd, .events = POLLIN };
	int status, ready;
	pid_t ret;

	ready = poll(&pfd, 1, timeout_ms);
	if (ready <= 0 || !(pfd.revents & POLLIN))
		kill(pid, SIGKILL);
	do {
		ret = waitpid(pid, &status, 0);
	} while (ret < 0 && errno == EINTR);
	if (ret < 0)
		status = failed("waitpid");
	else if (ready <= 0 || !(pfd.revents & POLLIN))
		status = -ETIMEDOUT;
	close(pidfd);
	return status;
}

static int check_pid1_view(void)
{
	struct stat proc1, self;
	struct statfs fs;
	char target[2];

	if (getpid() != 1) {
		note("payload: expected PID 1");
		return KSFT_FAIL;
	}
	if (getuid() || geteuid() || getgid() || getegid()) {
		note("PID 1: expected real and effective IDs 0:0");
		return KSFT_FAIL;
	}
	if (statfs("/", &fs) || fs.f_type != TMPFS_MAGIC) {
		note("PID 1: expected a tmpfs root");
		return KSFT_FAIL;
	}
	if (statfs("/proc", &fs) || fs.f_type != PROC_SUPER_MAGIC) {
		note("PID 1: expected procfs at /proc");
		return KSFT_FAIL;
	}
	if (readlink("/proc/self", target, sizeof(target)) != 1 ||
	    target[0] != '1' || stat("/proc/self", &self) ||
	    stat("/proc/1", &proc1) || !same_inode(&self, &proc1)) {
		note("PID 1: expected /proc/self to resolve to /proc/1");
		return KSFT_FAIL;
	}
	return KSFT_PASS;
}

static int exit_with_known_status(void)
{
	return INIT_EXIT_STATUS;
}

static noreturn void run_init(init_fn payload)
{
	if (syscall(__NR_close_range, 3U, UINT_MAX, 0U)) {
		failed("PID 1: close inherited descriptors");
		_exit(KSFT_FAIL);
	}
	_exit(payload());
}

static int write_map(pid_t pid, const char *file, const char *value)
{
	char path[64];
	size_t len = strlen(value);
	ssize_t n;
	int fd;

	snprintf(path, sizeof(path), "/proc/%d/%s", pid, file);
	fd = open(path, O_WRONLY | O_CLOEXEC);
	if (fd < 0)
		return failed(path);
	n = write(fd, value, len);
	if (n < 0)
		n = failed(path);
	else
		n = n == (ssize_t)len ? 0 : -EIO;
	close(fd);
	return n;
}

static int map_worker(pid_t pid, uid_t uid, gid_t gid)
{
	char map[64];
	int ret;

	snprintf(map, sizeof(map), "0 %u 1\n", uid);
	ret = write_map(pid, "uid_map", map);
	if (ret)
		return ret;
	ret = write_map(pid, "setgroups", "deny\n");
	if (ret)
		return ret;
	snprintf(map, sizeof(map), "0 %u 1\n", gid);
	return write_map(pid, "gid_map", map);
}

static int bind_runfd(int fs, int runfd)
{
	if (syscall(__NR_fsconfig, fs, FSCONFIG_SET_RUNFD, NULL, NULL, runfd) < 0)
		return -errno;
	return 0;
}

static int new_mount(const char *type, unsigned int flags, int runfd, int pidns)
{
	bool proc = !strcmp(type, "proc");
	int fs, ret;

	fs = syscall(__NR_fsopen, type, FSOPEN_CLOEXEC);
	if (fs < 0)
		return failed("fsopen");
	if (runfd >= 0) {
		ret = bind_runfd(fs, runfd);
		if (ret) {
			note("FSCONFIG_SET_RUNFD");
			goto out;
		}
	}
	if (pidns >= 0 && syscall(__NR_fsconfig, fs, FSCONFIG_SET_FD,
				  "pidns", NULL, pidns) < 0) {
		ret = failed("fsconfig(proc, pidns)");
		goto out;
	}
	if (proc && syscall(__NR_fsconfig, fs, FSCONFIG_SET_STRING,
			    "subset", "pid", 0) < 0) {
		ret = failed("fsconfig(proc, subset=pid)");
		goto out;
	}
	if (syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0) {
		ret = failed("FSCONFIG_CMD_CREATE");
		goto out;
	}
	ret = syscall(__NR_fsmount, fs, flags | FSMOUNT_CLOEXEC, 0);
	if (ret < 0)
		ret = failed("fsmount");
out:
	close(fs);
	return ret;
}

static noreturn void bootstrap_existing(int gate, init_fn payload)
{
	struct clone_args args = { .flags = CLONE_PIDFD, .exit_signal = SIGCHLD };
	int ns, tree, pidns, pidfd, ret;
	pid_t outer = getpid();
	char byte;

	if (read(gate, &byte, 1) != 1)
		_exit(KSFT_FAIL);
	close(gate);

	if (getuid() || getgid() || unshare(CLONE_NEWPID)) {
		note("bootstrap: expected mapped IDs and a PID namespace for children");
		_exit(KSFT_FAIL);
	}
	pidns = open("/proc/self/ns/pid_for_children", O_RDONLY | O_CLOEXEC);
	if (pidns < 0) {
		failed("bootstrap: open pid_for_children before PID 1");
		_exit(KSFT_FAIL);
	}
	ns = new_mount("tmpfs", FSMOUNT_NAMESPACE, -1, -1);
	if (ns < 0)
		_exit(KSFT_FAIL);
	if (setns(ns, CLONE_NEWNS) || mkdir("/proc", 0755)) {
		failed("bootstrap: enter tmpfs mount ns and create /proc");
		_exit(KSFT_FAIL);
	}
	close(ns);
	tree = new_mount("proc", 0, -1, pidns);
	if (tree < 0)
		_exit(KSFT_FAIL);
	close(pidns);
	if (syscall(__NR_move_mount, tree, "", AT_FDCWD, "/proc",
		    MOVE_MOUNT_F_EMPTY_PATH) < 0) {
		failed("bootstrap: attach procfs");
		_exit(KSFT_FAIL);
	}
	close(tree);
	if (getpid() != outer)
		_exit(KSFT_FAIL);

	args.pidfd = (uintptr_t)&pidfd;
	ret = syscall(__NR_clone3, &args, CLONE_ARGS_SIZE_VER2);
	if (!ret)
		run_init(payload);
	if (ret < 0) {
		failed("bootstrap: clone PID 1");
		_exit(KSFT_FAIL);
	}
	ret = reap(ret, pidfd, INIT_TIMEOUT_MS);
	if (ret < 0 || !WIFEXITED(ret)) {
		note("bootstrap: PID 1 did not exit normally");
		_exit(KSFT_FAIL);
	}
	_exit(WEXITSTATUS(ret));
}

static int launch_existing(init_fn payload)
{
	struct clone_args args = {
		.flags = CLONE_NEWUSER | CLONE_NEWNS | CLONE_PIDFD,
		.exit_signal = SIGCHLD,
	};
	int gate[2], pidfd, pid, ret, status;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, gate))
		return -errno;
	args.pidfd = (uintptr_t)&pidfd;
	pid = syscall(__NR_clone3, &args, CLONE_ARGS_SIZE_VER2);
	if (!pid) {
		close(gate[0]);
		bootstrap_existing(gate[1], payload);
	}
	ret = pid < 0 ? failed("clone bootstrap in new user/mount ns") : 0;
	close(gate[1]);
	if (ret) {
		close(gate[0]);
		return ret;
	}

	ret = map_worker(pid, geteuid(), getegid());
	if (!ret && send(gate[0], "!", 1, MSG_NOSIGNAL) != 1)
		ret = failed("release bootstrap");
	close(gate[0]);
	status = reap(pid, pidfd, BOOTSTRAP_TIMEOUT_MS);
	return ret ? ret : status;
}

#ifdef __NR_runfd
static int set_idmap(int userns, const struct userns_idmap_extent *uid,
		     const struct userns_idmap_extent *gid)
{
	struct userns_idmap ids = {
		.nr_uid_extents = !!uid, .uid_extents = (uintptr_t)uid,
		.nr_gid_extents = !!gid, .gid_extents = (uintptr_t)gid,
	};

	if (ioctl(userns, NS_SET_IDMAP, &ids) < 0)
		return -errno;
	return 0;
}

static int map_run(int runfd)
{
	struct userns_idmap_extent uid = { .lower_first = geteuid(), .count = 1 };
	struct userns_idmap_extent gid = { .lower_first = getegid(), .count = 1 };
	int userns, ret;

	userns = ioctl(runfd, RUNFD_GET_NSFD, CLONE_NEWUSER);
	if (userns < 0)
		return failed("open run user ns");
	ret = set_idmap(userns, &uid, &gid);
	if (ret)
		note("NS_SET_IDMAP");
	close(userns);
	return ret;
}

static int new_run(unsigned int flags)
{
	int runfd, ret;

	runfd = syscall(__NR_runfd, flags);
	if (runfd < 0)
		return failed("runfd()");
	ret = map_run(runfd);
	if (ret) {
		close(runfd);
		return ret;
	}
	return runfd;
}

static int attach_mount(int mntns, int tree, const char *target)
{
	if (syscall(__NR_move_mount, tree, "", mntns, target,
		    MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_MNTNS) < 0)
		return -errno;
	return 0;
}

static int mount_run(int runfd)
{
	int mntns, root, proc, ret;

	mntns = ioctl(runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	if (mntns < 0)
		return failed("open run mount ns");
	root = new_mount("tmpfs", 0, runfd, -1);
	if (root < 0) {
		ret = root;
		goto close_mntns;
	}
	if (mkdirat(root, "proc", 0755) || mkdirat(root, "mnt", 0755)) {
		ret = failed("runfd: create mountpoints");
		goto close_root;
	}
	ret = attach_mount(mntns, root, "/");
	if (ret) {
		note("runfd: attach tmpfs root");
		goto close_root;
	}
	proc = new_mount("proc", 0, runfd, -1);
	if (proc < 0) {
		ret = proc;
		goto close_root;
	}
	ret = attach_mount(mntns, proc, "proc");
	if (ret)
		note("runfd: attach procfs before PID 1");
	close(proc);
close_root:
	close(root);
close_mntns:
	close(mntns);
	return ret;
}

static pid_t clone_into_run(int runfd, int *pidfd)
{
	struct clone_args args = {
		.flags = CLONE_INTO_RUNFD | CLONE_PIDFD,
		.pidfd = (uintptr_t)pidfd,
		.exit_signal = SIGCHLD,
		.runfd = runfd,
	};

	return syscall(__NR_clone3, &args, sizeof(args));
}

static int start_run_init(int runfd, init_fn payload)
{
	int pidfd, pid, ret;
	__u32 status;

	pid = clone_into_run(runfd, &pidfd);
	if (!pid)
		run_init(payload);
	if (pid < 0)
		return failed("clone3(CLONE_INTO_RUNFD)");
	ret = reap(pid, pidfd, INIT_TIMEOUT_MS);
	if (ret < 0)
		return ret;
	if (ioctl(runfd, RUNFD_GET_EXIT_STATUS, &status) < 0)
		return failed("RUNFD_GET_EXIT_STATUS");
	if (status != (__u32)ret) {
		note("RUNFD_GET_EXIT_STATUS disagrees with waitpid");
		return -EPROTO;
	}
	return ret;
}

static int launch_runfd(init_fn payload)
{
	int runfd, ret;

	runfd = new_run(RUNFD_AUTOKILL);
	if (runfd < 0)
		return runfd;
	ret = mount_run(runfd);
	if (!ret)
		ret = start_run_init(runfd, payload);
	close(runfd);
	return ret;
}
#else
static int launch_runfd(init_fn payload)
{
	(void)payload;
	return -ENOSYS;
}
#endif

struct test_state {
	int peer_gate[2];
	pthread_t peer;
	int runfd;
	int mntns;
	int root;
	int source;
	int gate;
	int pidfd;
	pid_t init;
	int userns;
	struct userns_idmap_extent uid;
	struct userns_idmap_extent gid;
};

static void setup_peer(struct __test_metadata *_metadata, struct test_state *self)
{
	int ret;

	ASSERT_EQ(0, pipe2(self->peer_gate, O_CLOEXEC));
	ret = pthread_create(&self->peer, NULL, hold_thread, self->peer_gate);
	ASSERT_EQ(0, ret) TH_LOG("pthread_create: %s", strerror(ret));
}

static void expect_init_exit(struct __test_metadata *_metadata, int status,
			     int code)
{
	if (status == -ENOSYS)
		SKIP(return, "launch syscall not available");
	ASSERT_GE(status, 0) TH_LOG("launch: %s", strerror(-status));
	ASSERT_TRUE(WIFEXITED(status)) TH_LOG("wait status: %#x", status);
	EXPECT_EQ(code, WEXITSTATUS(status));
}

static void check_manager_state(struct __test_metadata *_metadata,
				int (*start)(init_fn payload))
{
	struct manager_state before, after;
	int status;
	size_t i;

	ASSERT_EQ(0, save_manager_state(&before));
	status = start(exit_with_known_status);
	ASSERT_EQ(0, save_manager_state(&after));
	EXPECT_EQ(0, memcmp(before.uids, after.uids, sizeof(before.uids)))
		TH_LOG("manager UIDs changed");
	EXPECT_EQ(0, memcmp(before.gids, after.gids, sizeof(before.gids)))
		TH_LOG("manager GIDs changed");
	for (i = 0; i < ARRAY_SIZE(manager_paths); i++)
		EXPECT_TRUE(same_inode(&before.paths[i], &after.paths[i]))
			TH_LOG("manager path changed: %s", manager_paths[i]);
	expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
}

static void test_helper_view(struct __test_metadata *_metadata,
			     struct test_state *self __maybe_unused)
{
	expect_init_exit(_metadata, launch_existing(check_pid1_view), KSFT_PASS);
}

static void test_helper_state(struct __test_metadata *_metadata,
			      struct test_state *self __maybe_unused)
{
	check_manager_state(_metadata, launch_existing);
}

static void test_helper_status(struct __test_metadata *_metadata,
			       struct test_state *self __maybe_unused)
{
	expect_init_exit(_metadata, launch_existing(exit_with_known_status),
			 INIT_EXIT_STATUS);
}

static void test_runfd_view(struct __test_metadata *_metadata,
			    struct test_state *self __maybe_unused)
{
	expect_init_exit(_metadata, launch_runfd(check_pid1_view), KSFT_PASS);
}

static void test_runfd_state(struct __test_metadata *_metadata,
			     struct test_state *self __maybe_unused)
{
	check_manager_state(_metadata, launch_runfd);
}

static void test_runfd_status(struct __test_metadata *_metadata,
			      struct test_state *self __maybe_unused)
{
	expect_init_exit(_metadata, launch_runfd(exit_with_known_status),
			 INIT_EXIT_STATUS);
}

#ifdef __NR_runfd
static void setup_root(struct __test_metadata *_metadata, struct test_state *self)
{
	self->runfd = new_run(RUNFD_AUTOKILL);
	if (self->runfd == -ENOSYS)
		SKIP(return, "runfd() not available");
	ASSERT_GE(self->runfd, 0);
	self->mntns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	ASSERT_GE(self->mntns, 0);
	self->root = new_mount("tmpfs", 0, self->runfd, -1);
	ASSERT_GE(self->root, 0);
	ASSERT_EQ(0, mkdirat(self->root, "mnt", 0755));
}

static void test_relative_mount(struct __test_metadata *_metadata,
				struct test_state *self)
{
	int tree = new_mount("tmpfs", 0, self->runfd, -1);

	ASSERT_GE(tree, 0);
	EXPECT_EQ(-ENOENT, attach_mount(self->mntns, tree, "mnt"));
	ASSERT_EQ(0, attach_mount(self->mntns, self->root, "/"));
	EXPECT_EQ(0, attach_mount(self->mntns, tree, "mnt"));
	close(tree);
}

static void test_second_root(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	int tree = new_mount("tmpfs", 0, self->runfd, -1);

	ASSERT_GE(tree, 0);
	ASSERT_EQ(0, attach_mount(self->mntns, self->root, "/"));
	EXPECT_EQ(-EBUSY, attach_mount(self->mntns, tree, "/"));
	EXPECT_EQ(0, attach_mount(self->mntns, tree, "mnt"));
	close(tree);
}

static void test_absolute_target(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	int tree = new_mount("tmpfs", 0, self->runfd, -1);

	ASSERT_GE(tree, 0);
	ASSERT_EQ(0, attach_mount(self->mntns, self->root, "/"));
	EXPECT_EQ(-EINVAL, attach_mount(self->mntns, tree, "/mnt"));
	EXPECT_EQ(0, attach_mount(self->mntns, tree, "mnt"));
	close(tree);
}

static int read_root_marker(void)
{
	char marker[2];

	if (readlink("/marker", marker, sizeof(marker)) != 1)
		return KSFT_FAIL;
	return marker[0];
}

static void test_private_roots(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	int other = new_run(RUNFD_AUTOKILL);
	int mntns, root, status;

	ASSERT_GE(other, 0);
	mntns = ioctl(other, RUNFD_GET_NSFD, CLONE_NEWNS);
	ASSERT_GE(mntns, 0);
	root = new_mount("tmpfs", 0, other, -1);
	ASSERT_GE(root, 0);
	ASSERT_EQ(0, symlinkat("A", self->root, "marker"));
	ASSERT_EQ(0, symlinkat("B", root, "marker"));
	ASSERT_EQ(0, attach_mount(self->mntns, self->root, "/"));
	ASSERT_EQ(0, attach_mount(mntns, root, "/"));
	close(root);
	close(mntns);

	status = start_run_init(self->runfd, read_root_marker);
	expect_init_exit(_metadata, status, 'A');
	status = start_run_init(other, read_root_marker);
	close(other);
	expect_init_exit(_metadata, status, 'B');
}

static void setup_source(struct __test_metadata *_metadata,
			 struct test_state *self)
{
	uid_t uid = geteuid();
	gid_t gid = getegid();

	ASSERT_EQ(0, unshare(CLONE_NEWUSER | CLONE_NEWNS));
	ASSERT_EQ(0, map_worker(getpid(), uid, gid));
	self->source = new_mount("tmpfs", FSMOUNT_NAMESPACE, -1, -1);
	ASSERT_GE(self->source, 0);
	ASSERT_EQ(0, setns(self->source, CLONE_NEWNS));

	self->runfd = new_run(RUNFD_AUTOKILL);
	if (self->runfd == -ENOSYS)
		SKIP(return, "runfd() not available");
	ASSERT_GE(self->runfd, 0);
	self->mntns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	ASSERT_GE(self->mntns, 0);
}

static int stat_only_mount(int mntns, struct statmount *sm)
{
	uint64_t ids[2], ns_id;
	ssize_t n;

	if (ioctl(mntns, NS_GET_MNTNS_ID, &ns_id))
		return failed("NS_GET_MNTNS_ID");
	if (!ns_id)
		return -EPROTO;
	n = listmount(LSMT_ROOT, ns_id, 0, ids, ARRAY_SIZE(ids), 0);
	if (n < 0)
		return failed("listmount");
	if (n != 1)
		return -EPROTO;
	if (statmount(ids[0], ns_id, 0, STATMOUNT_MNT_BASIC, sm, sizeof(*sm), 0))
		return failed("statmount");
	return sm->mask & STATMOUNT_MNT_BASIC ? 0 : -EPROTO;
}

static int clone_root(int mntns)
{
	if (syscall(__NR_move_mount, AT_FDCWD, "/", mntns, "/",
		    MOVE_MOUNT_T_MNTNS | MOVE_MOUNT_CLONE) < 0)
		return -errno;
	return 0;
}

static void test_source_restrictions(struct __test_metadata *_metadata,
				     struct test_state *self)
{
	struct mount_attr attr = {
		.attr_set = MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID |
			    MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC,
	};
	struct statmount clone;

	ASSERT_EQ(0, syscall(__NR_mount_setattr, AT_FDCWD, "/", 0, &attr,
			     sizeof(attr)));
	ASSERT_EQ(0, clone_root(self->mntns));
	ASSERT_EQ(0, stat_only_mount(self->mntns, &clone));
	EXPECT_EQ(attr.attr_set, clone.mnt_attr & attr.attr_set);
}

static void test_shared_clone(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	struct mount_attr attr = { .propagation = MS_SHARED };
	struct statmount source, clone;

	ASSERT_EQ(0, syscall(__NR_mount_setattr, AT_FDCWD, "/", 0, &attr,
			     sizeof(attr)));
	ASSERT_EQ(0, clone_root(self->mntns));
	ASSERT_EQ(0, stat_only_mount(self->source, &source));
	ASSERT_EQ(attr.propagation, source.mnt_propagation);
	ASSERT_NE(0ULL, source.mnt_peer_group);
	ASSERT_EQ(0, stat_only_mount(self->mntns, &clone));
	EXPECT_EQ((__u64)MS_SLAVE, clone.mnt_propagation);
	EXPECT_EQ(source.mnt_peer_group, clone.mnt_master);
}

static void test_staged_mount(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	struct statmount before, after;

	ASSERT_EQ(0, clone_root(self->mntns));
	ASSERT_EQ(0, stat_only_mount(self->mntns, &before));
	ASSERT_EQ(0, close(self->runfd));
	self->runfd = -1;
	ASSERT_EQ(0, stat_only_mount(self->mntns, &after));
	EXPECT_EQ(before.mnt_id, after.mnt_id);
}

static void setup_run(struct __test_metadata *_metadata,
		      struct test_state *self, unsigned int flags)
{
	self->runfd = new_run(flags);
	if (self->runfd == -ENOSYS)
		SKIP(return, "runfd() not available");
	ASSERT_GE(self->runfd, 0);
	ASSERT_EQ(0, mount_run(self->runfd));
}

static void setup_autokill(struct __test_metadata *_metadata,
			   struct test_state *self)
{
	setup_run(_metadata, self, RUNFD_AUTOKILL);
}

static void setup_no_autokill(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	setup_run(_metadata, self, 0);
}

static void hold_init_until(struct __test_metadata *_metadata,
			    struct test_state *self, init_fn on_release)
{
	int gate[2];
	char byte;

	ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, gate));
	self->init = clone_into_run(self->runfd, &self->pidfd);
	if (!self->init) {
		close(gate[0]);
		if (close(self->runfd) || getpid() != 1 ||
		    send(gate[1], "!", 1, MSG_NOSIGNAL) != 1)
			_exit(KSFT_FAIL);
		for (;;) {
			ssize_t n = read(gate[1], &byte, 1);

			if (!n)
				_exit(on_release());
			if (n < 0 || send(gate[1], &byte, 1, MSG_NOSIGNAL) != 1)
				_exit(KSFT_FAIL);
		}
	}
	close(gate[1]);
	self->gate = gate[0];
	ASSERT_GT(self->init, 0);
	ASSERT_EQ(1, read(self->gate, &byte, 1));
}

static void hold_init(struct __test_metadata *_metadata,
		      struct test_state *self)
{
	hold_init_until(_metadata, self, exit_with_known_status);
}

static void expect_no_exit(struct __test_metadata *_metadata, int runfd)
{
	struct pollfd pfd = { .fd = runfd, .events = POLLIN };
	__u32 status;

	EXPECT_EQ(0, poll(&pfd, 1, 0));
	ASSERT_EQ(-1, ioctl(runfd, RUNFD_GET_EXIT_STATUS, &status));
	EXPECT_EQ(EAGAIN, errno);
}

static void test_before_launch(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	expect_no_exit(_metadata, self->runfd);
	ASSERT_EQ(-1, ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWPID));
	EXPECT_EQ(ESRCH, errno);
}

static void test_live_pidns(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	int pidns;

	hold_init(_metadata, self);
	expect_no_exit(_metadata, self->runfd);
	pidns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWPID);
	ASSERT_GE(pidns, 0);
	EXPECT_EQ(CLONE_NEWPID, ioctl(pidns, NS_GET_NSTYPE));
	close(pidns);
}

static void test_join_pidns(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	struct stat init_ns, join_ns;
	int pidns, pidfd, pid, status;

	hold_init(_metadata, self);
	pidns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWPID);
	ASSERT_GE(pidns, 0);
	ASSERT_EQ(0, fstat(pidns, &init_ns));
	close(pidns);
	pid = clone_into_run(self->runfd, &pidfd);
	if (!pid) {
		if (getpid() <= 1 || stat("/proc/self/ns/pid", &join_ns) ||
		    !same_inode(&init_ns, &join_ns))
			_exit(KSFT_FAIL);
		_exit(KSFT_PASS);
	}
	ASSERT_GT(pid, 0);
	status = reap(pid, pidfd, INIT_TIMEOUT_MS);
	EXPECT_EQ(0, status);
}

static void wait_for_hangup(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	struct pollfd pfd = { .fd = self->runfd, .events = POLLIN };

	hold_init(_metadata, self);
	ASSERT_EQ(0, shutdown(self->gate, SHUT_WR));
	ASSERT_EQ(1, poll(&pfd, 1, INIT_TIMEOUT_MS));
	ASSERT_EQ(POLLHUP, pfd.revents);
}

static void test_dead_run(struct __test_metadata *_metadata,
			  struct test_state *self)
{
	int pidfd, pid, status;
	__u32 reported;

	wait_for_hangup(_metadata, self);
	ASSERT_EQ(0, ioctl(self->runfd, RUNFD_GET_EXIT_STATUS, &reported));
	status = reap(self->init, self->pidfd, INIT_TIMEOUT_MS);
	self->init = 0;
	expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
	EXPECT_EQ((__u32)status, reported);

	pid = clone_into_run(self->runfd, &pidfd);
	if (!pid)
		_exit(KSFT_FAIL);
	if (pid > 0)
		reap(pid, pidfd, INIT_TIMEOUT_MS);
	ASSERT_EQ(-1, pid);
	EXPECT_EQ(ESRCH, errno);
}

static void setup_maps(struct __test_metadata *_metadata, struct test_state *self)
{
	self->runfd = syscall(__NR_runfd, RUNFD_AUTOKILL);
	if (self->runfd < 0 && errno == ENOSYS)
		SKIP(return, "runfd() not available");
	ASSERT_GE(self->runfd, 0);
	self->userns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWUSER);
	ASSERT_GE(self->userns, 0);
	self->uid.lower_first = geteuid();
	self->uid.count = 1;
	self->gid.lower_first = getegid();
	self->gid.count = 1;
}

static void check_mapped_run(struct __test_metadata *_metadata, int runfd,
			     init_fn payload)
{
	int status;

	ASSERT_EQ(0, mount_run(runfd));
	status = start_run_init(runfd, payload);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_invalid_gid(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	self->gid.count = 0;
	ASSERT_EQ(-EINVAL, set_idmap(self->userns, &self->uid, &self->gid));
	self->gid.count = 1;
	ASSERT_EQ(0, set_idmap(self->userns, &self->uid, &self->gid));
	check_mapped_run(_metadata, self->runfd, check_pid1_view);
}

static void test_replace_uid(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	ASSERT_EQ(0, set_idmap(self->userns, &self->uid, &self->gid));
	self->uid.first = 1;
	ASSERT_EQ(-EPERM, set_idmap(self->userns, &self->uid, NULL));
	check_mapped_run(_metadata, self->runfd, check_pid1_view);
}

static void test_separate_maps(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	ASSERT_EQ(0, set_idmap(self->userns, &self->uid, NULL));
	ASSERT_EQ(0, set_idmap(self->userns, NULL, &self->gid));
	check_mapped_run(_metadata, self->runfd, check_pid1_view);
}

static int check_setgroups_denied(void)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3];

	if (check_pid1_view() != KSFT_PASS)
		return KSFT_FAIL;
	if (syscall(__NR_capget, &hdr, caps)) {
		note("PID 1: capget failed");
		return KSFT_FAIL;
	}
	if (!(caps[CAP_TO_INDEX(CAP_SETGID)].effective &
	      CAP_TO_MASK(CAP_SETGID))) {
		note("PID 1: expected CAP_SETGID");
		return KSFT_FAIL;
	}
	if (setgroups(0, NULL) != -1 || errno != EPERM) {
		note("PID 1: expected setgroups to fail with EPERM");
		return KSFT_FAIL;
	}
	return KSFT_PASS;
}

static void test_deny_setgroups(struct __test_metadata *_metadata,
				struct test_state *self)
{
	ASSERT_EQ(0, set_idmap(self->userns, &self->uid, &self->gid));
	check_mapped_run(_metadata, self->runfd, check_setgroups_denied);
}

static void check_tmpfs_context(struct __test_metadata *_metadata, int fs,
				int mntns)
{
	int tree;

	ASSERT_EQ(0, syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE,
			     NULL, NULL, 0));
	tree = syscall(__NR_fsmount, fs, FSMOUNT_CLOEXEC, 0);
	ASSERT_GE(tree, 0);
	if (mntns >= 0)
		EXPECT_EQ(0, attach_mount(mntns, tree, "/"));
	close(tree);
}

static void test_require_binding(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	int fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);

	ASSERT_GE(fs, 0);
	ASSERT_EQ(-1, syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE,
			      NULL, NULL, 0));
	ASSERT_EQ(EPERM, errno);
	ASSERT_EQ(0, bind_runfd(fs, self->runfd));
	check_tmpfs_context(_metadata, fs, self->mntns);
	close(fs);
}

static void test_rebind(struct __test_metadata *_metadata,
			struct test_state *self)
{
	int fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);
	int other = new_run(RUNFD_AUTOKILL);

	ASSERT_GE(fs, 0);
	ASSERT_GE(other, 0);
	ASSERT_EQ(0, bind_runfd(fs, self->runfd));
	ASSERT_EQ(-EBUSY, bind_runfd(fs, other));
	check_tmpfs_context(_metadata, fs, self->mntns);
	close(other);
	close(fs);
}

static void test_retry_binding(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	int fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);

	ASSERT_GE(fs, 0);
	ASSERT_EQ(-EINVAL, bind_runfd(fs, self->mntns));
	ASSERT_EQ(0, bind_runfd(fs, self->runfd));
	check_tmpfs_context(_metadata, fs, self->mntns);
	close(fs);
}

static void check_late_bind(struct __test_metadata *_metadata, int runfd,
			    const char *mode, int expected)
{
	int fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);
	int ret;

	ASSERT_GE(fs, 0);
	ret = syscall(__NR_fsconfig, fs, FSCONFIG_SET_STRING, "mode", mode, 0);
	ASSERT_EQ(expected, ret < 0 ? -errno : ret);
	ASSERT_EQ(-EBUSY, bind_runfd(fs, runfd));
	check_tmpfs_context(_metadata, fs, -1);
	close(fs);
}

static void test_late_binding(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	/* Mount authority allows parsing before the first bind. */
	check_late_bind(_metadata, self->runfd, "0755", 0);
	check_late_bind(_metadata, self->runfd, "invalid", -EINVAL);
}

static int stat_run_ns(int runfd, int type, struct stat *st)
{
	int fd = ioctl(runfd, RUNFD_GET_NSFD, type);
	int ret;

	if (fd < 0)
		return -errno;
	ret = fstat(fd, st) < 0 ? -errno : 0;
	close(fd);
	return ret;
}

static void check_share_ns(struct __test_metadata *_metadata, int runfd,
			   const char *path, int expected)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	int ret;

	ASSERT_GE(fd, 0) TH_LOG("open %s: %m", path);
	ret = ioctl(runfd, RUNFD_SHARE_NSFD, fd);
	ASSERT_EQ(expected, ret < 0 ? -errno : ret) TH_LOG("share %s", path);
	close(fd);
}

static void check_init_ns(struct __test_metadata *_metadata, int runfd,
			  const char *path, const struct stat *expected)
{
	struct stat ns;
	int pidfd, pid, status;

	pid = clone_into_run(runfd, &pidfd);
	if (!pid) {
		if (getpid() != 1 || stat(path, &ns) || !same_inode(expected, &ns))
			_exit(KSFT_FAIL);
		_exit(KSFT_PASS);
	}
	ASSERT_GT(pid, 0);
	status = reap(pid, pidfd, INIT_TIMEOUT_MS);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_private_uts(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	struct stat manager, run;

	ASSERT_EQ(0, stat("/proc/self/ns/uts", &manager));
	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWUTS, &run));
	ASSERT_FALSE(same_inode(&manager, &run));
	check_init_ns(_metadata, self->runfd, "/proc/self/ns/uts", &run);
}

static void check_shared_ns(struct __test_metadata *_metadata, int runfd,
			    int type, const char *path)
{
	struct stat manager, run;
	int ret = stat_run_ns(runfd, type, &run);

	if (type == CLONE_NEWTIME && ret == -EOPNOTSUPP)
		SKIP(return, "time namespaces not enabled");
	ASSERT_EQ(0, ret);
	ASSERT_EQ(0, stat(path, &manager));
	ASSERT_FALSE(same_inode(&manager, &run));
	check_share_ns(_metadata, runfd, path, 0);
	ASSERT_EQ(0, stat_run_ns(runfd, type, &run));
	ASSERT_TRUE(same_inode(&manager, &run));
	check_init_ns(_metadata, runfd, path, &manager);
}

static void test_shared_uts(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	check_shared_ns(_metadata, self->runfd, CLONE_NEWUTS, "/proc/self/ns/uts");
}

static void test_invalid_share(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	struct stat mnt, user, after;
	int status;

	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWNS, &mnt));
	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWUSER, &user));
	check_share_ns(_metadata, self->runfd, "/proc/self/ns/mnt", -EINVAL);
	check_share_ns(_metadata, self->runfd, "/proc/self/ns/user", -EINVAL);
	check_share_ns(_metadata, self->runfd, "/proc/self/ns/pid", -EINVAL);
	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWNS, &after));
	EXPECT_TRUE(same_inode(&mnt, &after));
	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWUSER, &after));
	EXPECT_TRUE(same_inode(&user, &after));

	/* The PID namespace is not exposed until PID 1 starts. */
	status = start_run_init(self->runfd, check_pid1_view);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_late_share(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	struct stat before, after;

	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWUTS, &before));
	hold_init(_metadata, self);
	check_share_ns(_metadata, self->runfd, "/proc/self/ns/uts", -EBUSY);
	ASSERT_EQ(0, stat_run_ns(self->runfd, CLONE_NEWUTS, &after));
	EXPECT_TRUE(same_inode(&before, &after));
}

static void ping_init(struct __test_metadata *_metadata, int gate)
{
	char reply;

	ASSERT_EQ(1, send(gate, "?", 1, MSG_NOSIGNAL));
	ASSERT_EQ(1, read(gate, &reply, 1));
	ASSERT_EQ('?', reply);
}

static void close_and_expect_kill(struct __test_metadata *_metadata,
				  struct test_state *run)
{
	int status;

	ASSERT_EQ(0, close(run->runfd));
	run->runfd = -1;
	/* Keep the socket open so EOF cannot cause PID 1 to exit. */
	status = reap(run->init, run->pidfd, INIT_TIMEOUT_MS);
	run->init = 0;
	ASSERT_GE(status, 0);
	ASSERT_TRUE(WIFSIGNALED(status)) TH_LOG("wait status: %#x", status);
	EXPECT_EQ(SIGKILL, WTERMSIG(status));
}

static void test_autokill(struct __test_metadata *_metadata,
			  struct test_state *self)
{
	hold_init(_metadata, self);
	close_and_expect_kill(_metadata, self);
}

static void test_duplicate_close(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	int fd;

	hold_init(_metadata, self);
	fd = dup(self->runfd);
	ASSERT_GE(fd, 0);
	ASSERT_EQ(0, close(fd));
	ping_init(_metadata, self->gate);
	close_and_expect_kill(_metadata, self);
}

static void test_last_close(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	hold_init(_metadata, self);
	ASSERT_EQ(0, close(self->runfd));
	self->runfd = -1;
	/* Teardown closes the socket and checks for a normal exit. */
	ping_init(_metadata, self->gate);
}

static void test_namespace_close(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	int nsfd;

	hold_init(_metadata, self);
	nsfd = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	ASSERT_GE(nsfd, 0);
	close_and_expect_kill(_metadata, self);
	close(nsfd);
}

static void test_unknown_flags(struct __test_metadata *_metadata,
			       struct test_state *self __maybe_unused)
{
	ASSERT_EQ(-1, syscall(__NR_runfd, 1U << 31));
	EXPECT_EQ(EINVAL, errno);
}

static void test_cloexec(struct __test_metadata *_metadata,
			 struct test_state *self)
{
	EXPECT_EQ(FD_CLOEXEC, fcntl(self->runfd, F_GETFD));
	EXPECT_EQ(FD_CLOEXEC, fcntl(self->mntns, F_GETFD));
}

static void test_zero_type(struct __test_metadata *_metadata,
			   struct test_state *self)
{
	ASSERT_EQ(-1, ioctl(self->runfd, RUNFD_GET_NSFD, 0));
	EXPECT_EQ(EINVAL, errno);
}

static void test_unknown_ioctl(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	ASSERT_EQ(-1, ioctl(self->runfd, _IO(RUNFD_IOCTL_MAGIC, 0xff), 0));
	EXPECT_EQ(ENOTTY, errno);
}

static void reject_clone(struct __test_metadata *_metadata, int fd,
			 __u64 flags, size_t size, int error)
{
	int pidfd, pid;
	struct clone_args args = {
		.flags = CLONE_INTO_RUNFD | CLONE_PIDFD | flags,
		.pidfd = (uintptr_t)&pidfd,
		.exit_signal = SIGCHLD,
		.runfd = fd,
	};

	pid = syscall(__NR_clone3, &args, size);
	if (!pid)
		_exit(KSFT_FAIL);
	if (pid > 0)
		reap(pid, pidfd, INIT_TIMEOUT_MS);
	ASSERT_EQ(-1, pid);
	EXPECT_EQ(error, errno);
}

static void test_retry_launch(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	int status;

	reject_clone(_metadata, self->runfd, 0, CLONE_ARGS_SIZE_VER3, ENOENT);
	ASSERT_EQ(0, mount_run(self->runfd));
	status = start_run_init(self->runfd, check_pid1_view);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_clone_flags(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	const unsigned int flags[] = { CLONE_FILES, CLONE_FS, CLONE_NEWNS };
	size_t i;

	for (i = 0; i < ARRAY_SIZE(flags); i++)
		reject_clone(_metadata, self->runfd, flags[i],
			     CLONE_ARGS_SIZE_VER3, EINVAL);
}

static void test_clone_fds(struct __test_metadata *_metadata,
			   struct test_state *self)
{
	int fd = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWNS);

	ASSERT_GE(fd, 0);
	reject_clone(_metadata, fd, 0, CLONE_ARGS_SIZE_VER3, EINVAL);
	ASSERT_EQ(0, close(fd));
	reject_clone(_metadata, fd, 0, CLONE_ARGS_SIZE_VER3, EBADF);
}

static void test_clone_size(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	reject_clone(_metadata, self->runfd, 0, CLONE_ARGS_SIZE_VER2, EINVAL);
}

static int signal_run(int runfd, int sig)
{
	if (syscall(__NR_pidfd_send_signal, runfd, sig, NULL, 0))
		return -errno;
	return 0;
}

static void test_signal_before(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	EXPECT_EQ(-ESRCH, signal_run(self->runfd, 0));
}

static void test_signal_live(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	hold_init(_metadata, self);
	EXPECT_EQ(0, signal_run(self->runfd, 0));
	ping_init(_metadata, self->gate);
}

static int check_pending_signal(void)
{
	sigset_t pending;

	if (sigpending(&pending) || sigismember(&pending, SIGUSR1) != 1)
		return KSFT_FAIL;
	return INIT_EXIT_STATUS;
}

static void test_signal_group(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	struct timespec timeout = { .tv_sec = INIT_TIMEOUT_MS / 1000 };
	int pidfd, pid, status;
	sigset_t set;

	/* Both children inherit the blocked signal before becoming visible. */
	sigemptyset(&set);
	sigaddset(&set, SIGUSR1);
	ASSERT_EQ(0, sigprocmask(SIG_BLOCK, &set, NULL));
	hold_init_until(_metadata, self, check_pending_signal);
	pid = clone_into_run(self->runfd, &pidfd);
	if (!pid) {
		if (getpid() <= 1 || sigtimedwait(&set, NULL, &timeout) != SIGUSR1)
			_exit(KSFT_FAIL);
		_exit(KSFT_PASS);
	}
	ASSERT_GT(pid, 0);
	EXPECT_EQ(0, signal_run(self->runfd, SIGUSR1));
	status = reap(pid, pidfd, INIT_TIMEOUT_MS);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_signal_after(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	int status = start_run_init(self->runfd, exit_with_known_status);

	expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
	EXPECT_EQ(-ESRCH, signal_run(self->runfd, 0));
}

static void test_repeat_status(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	__u32 first, second;

	wait_for_hangup(_metadata, self);
	ASSERT_EQ(0, ioctl(self->runfd, RUNFD_GET_EXIT_STATUS, &first));
	ASSERT_EQ(0, ioctl(self->runfd, RUNFD_GET_EXIT_STATUS, &second));
	EXPECT_EQ(first, second);
	ASSERT_TRUE(WIFEXITED(first));
	EXPECT_EQ(INIT_EXIT_STATUS, WEXITSTATUS((int)first));
}

static void test_status_after_wait(struct __test_metadata *_metadata,
				   struct test_state *self)
{
	__u32 before, after;
	int status;

	wait_for_hangup(_metadata, self);
	ASSERT_EQ(0, ioctl(self->runfd, RUNFD_GET_EXIT_STATUS, &before));
	status = reap(self->init, self->pidfd, INIT_TIMEOUT_MS);
	self->init = 0;
	expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
	ASSERT_EQ(0, ioctl(self->runfd, RUNFD_GET_EXIT_STATUS, &after));
	EXPECT_EQ((__u32)status, before);
	EXPECT_EQ(before, after);
}

static void test_killed_status(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	__u32 reported;
	int status;

	hold_init(_metadata, self);
	ASSERT_EQ(0, signal_run(self->runfd, SIGKILL));
	status = reap(self->init, self->pidfd, INIT_TIMEOUT_MS);
	self->init = 0;
	ASSERT_GE(status, 0);
	ASSERT_TRUE(WIFSIGNALED(status));
	EXPECT_EQ(SIGKILL, WTERMSIG(status));
	ASSERT_EQ(0, ioctl(self->runfd, RUNFD_GET_EXIT_STATUS, &reported));
	EXPECT_EQ((__u32)status, reported);
}

static void test_persistent_hangup(struct __test_metadata *_metadata,
				   struct test_state *self)
{
	struct pollfd pfd = { .fd = self->runfd, .events = POLLIN };
	int status;

	wait_for_hangup(_metadata, self);
	status = reap(self->init, self->pidfd, INIT_TIMEOUT_MS);
	self->init = 0;
	expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
	ASSERT_EQ(1, poll(&pfd, 1, 0));
	EXPECT_EQ(POLLHUP, pfd.revents);
}

static void add_live_mount(struct __test_metadata *_metadata, int runfd)
{
	int mntns = ioctl(runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	int tree;

	ASSERT_GE(mntns, 0);
	tree = new_mount("tmpfs", 0, runfd, -1);
	ASSERT_GE(tree, 0);
	ASSERT_EQ(0, mkdirat(tree, "live", 0755));
	ASSERT_EQ(0, attach_mount(mntns, tree, "mnt"));
	close(tree);
	close(mntns);
}

static int check_live_mount(void)
{
	struct stat root, marker;

	if (stat("/", &root) || stat("/mnt/live", &marker) ||
	    root.st_dev == marker.st_dev || !S_ISDIR(marker.st_mode))
		return KSFT_FAIL;
	return INIT_EXIT_STATUS;
}

static void test_count_mounts(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	uint64_t ids[4], ns_id;
	int mntns;

	hold_init(_metadata, self);
	mntns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	ASSERT_GE(mntns, 0);
	ASSERT_EQ(0, ioctl(mntns, NS_GET_MNTNS_ID, &ns_id));
	ASSERT_NE((uint64_t)0, ns_id);
	ASSERT_EQ(2, listmount(LSMT_ROOT, ns_id, 0, ids, ARRAY_SIZE(ids), 0));
	add_live_mount(_metadata, self->runfd);
	EXPECT_EQ(3, listmount(LSMT_ROOT, ns_id, 0, ids, ARRAY_SIZE(ids), 0));
	close(mntns);
}

static void test_init_mount(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	hold_init_until(_metadata, self, check_live_mount);
	add_live_mount(_metadata, self->runfd);
}

static void test_join_mount(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	int pid, pidfd, status;

	hold_init(_metadata, self);
	add_live_mount(_metadata, self->runfd);
	pid = clone_into_run(self->runfd, &pidfd);
	if (!pid)
		_exit(getpid() > 1 ? check_live_mount() : KSFT_FAIL);
	ASSERT_GT(pid, 0);
	status = reap(pid, pidfd, INIT_TIMEOUT_MS);
	expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
}

static int check_empty_mountpoint(void)
{
	struct stat root, mnt;

	if (stat("/", &root) || stat("/mnt", &mnt) || root.st_dev != mnt.st_dev)
		return KSFT_FAIL;
	return stat("/mnt/live", &mnt) < 0 && errno == ENOENT ? KSFT_PASS : KSFT_FAIL;
}

static void test_private_mount(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	int other = new_run(RUNFD_AUTOKILL);
	int status;

	ASSERT_GE(other, 0);
	ASSERT_EQ(0, mount_run(other));
	hold_init_until(_metadata, self, check_live_mount);
	add_live_mount(_metadata, self->runfd);
	status = start_run_init(other, check_empty_mountpoint);
	close(other);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static int check_owner(const char *path, unsigned long magic)
{
	struct statfs fs;
	struct stat st;

	if (statfs(path, &fs) || (unsigned long)fs.f_type != magic ||
	    stat(path, &st) || st.st_uid || st.st_gid)
		return KSFT_FAIL;
	return KSFT_PASS;
}

static int check_tmpfs(void)
{
	return check_owner("/mnt", TMPFS_MAGIC);
}

static int check_ramfs(void)
{
	return check_owner("/mnt", RAMFS_MAGIC);
}

static int check_devpts(void)
{
	return check_owner("/mnt/ptmx", DEVPTS_SUPER_MAGIC);
}

static int check_mqueue(void)
{
	struct mq_attr attr = { .mq_maxmsg = 1, .mq_msgsize = 1 };
	struct stat queue, entry;
	int fd, ret;

	fd = syscall(__NR_mq_open, "runfd", O_CREAT | O_EXCL | O_RDWR, 0600, &attr);
	if (fd < 0)
		return KSFT_FAIL;
	ret = fstat(fd, &queue) || stat("/mnt/runfd", &entry) ||
	      !same_inode(&queue, &entry);
	close(fd);
	if (syscall(__NR_mq_unlink, "runfd"))
		return KSFT_FAIL;
	return ret ? KSFT_FAIL : KSFT_PASS;
}

static void check_run_fs(struct __test_metadata *_metadata,
			 struct test_state *self, const char *type, init_fn check)
{
	int tree = new_mount(type, 0, self->runfd, -1);
	int status;

	ASSERT_GE(tree, 0) TH_LOG("mount %s: %s", type, strerror(-tree));
	ASSERT_EQ(0, attach_mount(self->mntns, self->root, "/"));
	ASSERT_EQ(0, attach_mount(self->mntns, tree, "mnt"));
	close(tree);
	status = start_run_init(self->runfd, check);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_tmpfs_owner(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	check_run_fs(_metadata, self, "tmpfs", check_tmpfs);
}

static void test_ramfs_owner(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	check_run_fs(_metadata, self, "ramfs", check_ramfs);
}

static void test_devpts_owner(struct __test_metadata *_metadata,
			      struct test_state *self)
{
	check_run_fs(_metadata, self, "devpts", check_devpts);
}

static void test_mqueue_ipc(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	if (syscall(__NR_mq_getsetattr, -1, NULL, NULL) < 0 && errno == ENOSYS)
		SKIP(return, "POSIX message queues not enabled");
	check_run_fs(_metadata, self, "mqueue", check_mqueue);
}

static void test_shared_ipc(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	check_shared_ns(_metadata, self->runfd, CLONE_NEWIPC, "/proc/self/ns/ipc");
}

static void test_shared_net(struct __test_metadata *_metadata,
			    struct test_state *self)
{
	check_shared_ns(_metadata, self->runfd, CLONE_NEWNET, "/proc/self/ns/net");
}

static void test_shared_cgroup(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	check_shared_ns(_metadata, self->runfd, CLONE_NEWCGROUP,
			"/proc/self/ns/cgroup");
}

static void test_shared_time(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	check_shared_ns(_metadata, self->runfd, CLONE_NEWTIME, "/proc/self/ns/time");
}

#define NR_CALLERS 4

struct launch_group {
	pthread_barrier_t barrier;
	int runfd;
	int gate[2];
};

struct caller {
	struct launch_group *group;
	pthread_t thread;
	int index;
	int pidfd;
	pid_t pid;
};

struct child_report {
	int index;
	pid_t pid;
	struct stat pidns;
};

static void *launch_caller(void *arg)
{
	struct caller *caller = arg;
	struct launch_group *group = caller->group;
	struct child_report report = { .index = caller->index };
	int ret, fd = group->gate[1];
	char byte;

	ret = pthread_barrier_wait(&group->barrier);
	if (ret && ret != PTHREAD_BARRIER_SERIAL_THREAD) {
		caller->pid = -ret;
		return NULL;
	}
	caller->pid = clone_into_run(group->runfd, &caller->pidfd);
	if (caller->pid < 0)
		caller->pid = -errno;
	if (caller->pid)
		return NULL;

	close(group->gate[0]);
	close(group->runfd);
	report.pid = getpid();
	if (stat("/proc/self/ns/pid", &report.pidns) ||
	    send(fd, &report, sizeof(report), MSG_NOSIGNAL) != sizeof(report))
		_exit(KSFT_FAIL);
	/* Keep init alive until all joiners have been reaped. */
	if (report.pid == 1 && read(fd, &byte, 1) != 0)
		_exit(KSFT_FAIL);
	_exit(KSFT_PASS);
}

static void launch_together(struct __test_metadata *_metadata, int runfd,
			    bool running, int expected_error)
{
	struct launch_group group = { .runfd = runfd };
	struct caller callers[NR_CALLERS];
	pid_t pids[NR_CALLERS] = {};
	struct stat pidns;
	int i, init = -1;

	ASSERT_EQ(0, socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0,
				group.gate));
	ASSERT_EQ(0, pthread_barrier_init(&group.barrier, NULL, NR_CALLERS));
	for (i = 0; i < NR_CALLERS; i++) {
		callers[i].group = &group;
		callers[i].index = i;
		ASSERT_EQ(0, pthread_create(&callers[i].thread, NULL,
					    launch_caller, &callers[i]));
	}
	for (i = 0; i < NR_CALLERS; i++)
		ASSERT_EQ(0, pthread_join(callers[i].thread, NULL));
	pthread_barrier_destroy(&group.barrier);
	close(group.gate[1]);
	if (expected_error) {
		close(group.gate[0]);
		for (i = 0; i < NR_CALLERS; i++)
			ASSERT_EQ(-expected_error, callers[i].pid);
		return;
	}

	for (i = 0; i < NR_CALLERS; i++)
		ASSERT_GT(callers[i].pid, 0);
	ASSERT_EQ(0, stat_run_ns(runfd, CLONE_NEWPID, &pidns));
	for (i = 0; i < NR_CALLERS; i++) {
		struct child_report report;
		int j;

		ASSERT_EQ((ssize_t)sizeof(report),
			  read(group.gate[0], &report, sizeof(report)));
		ASSERT_GE(report.index, 0);
		ASSERT_LT(report.index, NR_CALLERS);
		ASSERT_EQ(0, pids[report.index]);
		ASSERT_GT(report.pid, 0);
		for (j = 0; j < NR_CALLERS; j++)
			EXPECT_NE(pids[j], report.pid);
		pids[report.index] = report.pid;
		EXPECT_TRUE(same_inode(&pidns, &report.pidns));
		if (report.pid == 1)
			init = report.index;
	}
	EXPECT_EQ(!running, init >= 0);
	for (i = 0; i < NR_CALLERS; i++) {
		if (i != init)
			EXPECT_EQ(0, reap(callers[i].pid, callers[i].pidfd,
					  INIT_TIMEOUT_MS));
	}
	close(group.gate[0]);
	if (init >= 0)
		EXPECT_EQ(0, reap(callers[init].pid, callers[init].pidfd,
				  INIT_TIMEOUT_MS));
}

static void test_concurrent_init(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	launch_together(_metadata, self->runfd, false, 0);
}

static void test_concurrent_join(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	hold_init(_metadata, self);
	launch_together(_metadata, self->runfd, true, 0);
	ping_init(_metadata, self->gate);
}

static void test_concurrent_retry(struct __test_metadata *_metadata,
				  struct test_state *self)
{
	int status;

	launch_together(_metadata, self->runfd, false, ENOENT);
	ASSERT_EQ(0, mount_run(self->runfd));
	status = start_run_init(self->runfd, check_pid1_view);
	expect_init_exit(_metadata, status, KSFT_PASS);
}

static void test_clone_authority(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	EXPECT_EQ(-EPERM, clone_root(self->mntns));
	EXPECT_EQ(0, attach_mount(self->mntns, self->root, "/"));
}

static void stage_target(struct __test_metadata *_metadata,
			 struct test_state *self)
{
	int root = new_mount("tmpfs", 0, self->runfd, -1);

	ASSERT_GE(root, 0);
	ASSERT_EQ(0, mkdirat(root, "mnt", 0755));
	ASSERT_EQ(0, attach_mount(self->mntns, root, "/"));
	close(root);
}

static void test_shared_target(struct __test_metadata *_metadata,
			       struct test_state *self)
{
	int tree = new_mount("tmpfs", 0, -1, -1);

	ASSERT_GE(tree, 0);
	stage_target(_metadata, self);
	ASSERT_EQ(0, setns(self->mntns, CLONE_NEWNS));
	ASSERT_EQ(0, mount(NULL, "/", NULL, MS_SHARED, NULL));
	ASSERT_EQ(0, setns(self->source, CLONE_NEWNS));
	EXPECT_EQ(-EINVAL, attach_mount(self->mntns, tree, "mnt"));
	ASSERT_EQ(-1, syscall(__NR_move_mount, AT_FDCWD, "/", self->mntns,
			      "mnt", MOVE_MOUNT_T_MNTNS | MOVE_MOUNT_CLONE));
	EXPECT_EQ(EINVAL, errno);
	ASSERT_EQ(0, setns(self->mntns, CLONE_NEWNS));
	ASSERT_EQ(0, mount(NULL, "/", NULL, MS_PRIVATE, NULL));
	ASSERT_EQ(0, setns(self->source, CLONE_NEWNS));
	EXPECT_EQ(0, attach_mount(self->mntns, tree, "mnt"));
	close(tree);
}

static int detach_import(void)
{
	struct stat root, imported, child, after;

	if (stat("/", &root) || stat("/mnt", &imported) ||
	    stat("/mnt/sub", &child) || root.st_dev == imported.st_dev ||
	    imported.st_dev == child.st_dev)
		return KSFT_FAIL;
	if (umount2("/mnt/sub", MNT_DETACH) != -1 || errno != EINVAL)
		return KSFT_FAIL;
	if (umount2("/mnt", MNT_DETACH) || stat("/mnt", &after))
		return KSFT_FAIL;
	return after.st_dev == root.st_dev ? KSFT_PASS : KSFT_FAIL;
}

static void test_locked_tree(struct __test_metadata *_metadata,
			     struct test_state *self)
{
	struct stat before, after;
	int status;

	stage_target(_metadata, self);
	ASSERT_EQ(0, mkdir("/sub", 0755));
	ASSERT_EQ(0, mount("tmpfs", "/sub", "tmpfs", 0, NULL));
	ASSERT_EQ(0, stat("/sub", &before));
	ASSERT_EQ(0, syscall(__NR_move_mount, AT_FDCWD, "/", self->mntns,
			     "mnt", MOVE_MOUNT_T_MNTNS | MOVE_MOUNT_CLONE));
	status = start_run_init(self->runfd, detach_import);
	expect_init_exit(_metadata, status, KSFT_PASS);
	ASSERT_EQ(0, stat("/sub", &after));
	EXPECT_TRUE(same_inode(&before, &after));
}

static void test_detached_peers(struct __test_metadata *_metadata,
				struct test_state *self)
{
	int tree;

	/* A private root can still contain a shared submount. */
	ASSERT_EQ(0, mkdir("/sub", 0755));
	ASSERT_EQ(0, mount("tmpfs", "/sub", "tmpfs", 0, NULL));
	ASSERT_EQ(0, mount(NULL, "/sub", NULL, MS_SHARED, NULL));
	tree = syscall(__NR_open_tree, AT_FDCWD, "/",
		       OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC | AT_RECURSIVE);
	ASSERT_GE(tree, 0);
	EXPECT_EQ(-EINVAL, attach_mount(self->mntns, tree, "/"));
	close(tree);
	ASSERT_EQ(0, mount(NULL, "/", NULL, MS_SHARED, NULL));
	tree = syscall(__NR_open_tree, AT_FDCWD, "/",
		       OPEN_TREE_CLONE | OPEN_TREE_CLOEXEC);
	ASSERT_GE(tree, 0);
	EXPECT_EQ(-EINVAL, attach_mount(self->mntns, tree, "/"));
	close(tree);
	EXPECT_EQ(0, clone_root(self->mntns));
}

static void test_map_credentials(struct __test_metadata *_metadata,
				 struct test_state *self)
{
	int pidfd, pid, sibling = dup(self->userns);
	struct clone_args args = {
		.flags = CLONE_NEWUSER | CLONE_FILES | CLONE_PIDFD,
		.pidfd = (uintptr_t)&pidfd,
		.exit_signal = SIGCHLD,
	};

	ASSERT_GE(sibling, 0);
	pid = syscall(__NR_clone3, &args, sizeof(args));
	if (!pid) {
		char path[64];
		int fd;

		if (set_idmap(self->userns, &self->uid, NULL) != -EPERM)
			_exit(KSFT_FAIL);
		/* Return a new file description through the shared fd table. */
		snprintf(path, sizeof(path), "/proc/self/fd/%d", self->userns);
		fd = open(path, O_RDONLY | O_CLOEXEC);
		if (fd < 0 || dup3(fd, sibling, O_CLOEXEC) < 0)
			_exit(KSFT_FAIL);
		close(fd);
		_exit(KSFT_PASS);
	}
	ASSERT_GT(pid, 0);
	ASSERT_EQ(0, reap(pid, pidfd, INIT_TIMEOUT_MS));
	EXPECT_EQ(-EPERM, set_idmap(sibling, &self->uid, NULL));
	close(sibling);
	EXPECT_EQ(0, set_idmap(self->userns, &self->uid, NULL));
}

static void test_bind_credentials(struct __test_metadata *_metadata,
				  struct test_state *self __maybe_unused)
{
	int fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);
	uid_t uid = geteuid();
	gid_t gid = getegid();
	int runfd;

	ASSERT_GE(fs, 0);
	ASSERT_EQ(0, unshare(CLONE_NEWUSER));
	ASSERT_EQ(0, map_worker(getpid(), uid, gid));
	runfd = new_run(RUNFD_AUTOKILL);
	ASSERT_GE(runfd, 0);
	EXPECT_EQ(-EPERM, bind_runfd(fs, runfd));
	close(fs);
	fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);
	ASSERT_GE(fs, 0);
	EXPECT_EQ(0, bind_runfd(fs, runfd));
	close(fs);
	close(runfd);
}

static void test_import_authority(struct __test_metadata *_metadata,
				  struct test_state *self)
{
	struct __user_cap_header_struct hdr = {
		.version = _LINUX_CAPABILITY_VERSION_3,
	};
	struct __user_cap_data_struct caps[_LINUX_CAPABILITY_U32S_3];
	int tree = new_mount("tmpfs", 0, -1, -1);
	int ns;

	ASSERT_GE(tree, 0);
	ASSERT_EQ(0, syscall(__NR_capget, &hdr, caps));
	caps[CAP_TO_INDEX(CAP_SYS_ADMIN)].effective &= ~CAP_TO_MASK(CAP_SYS_ADMIN);
	ASSERT_EQ(0, syscall(__NR_capset, &hdr, caps));
	/* Dropping the capability here does not change ownership of the run. */
	ns = ioctl(self->runfd, RUNFD_GET_NSFD, CLONE_NEWNS);
	ASSERT_GE(ns, 0);
	close(ns);
	EXPECT_EQ(-EPERM, attach_mount(self->mntns, tree, "/"));
	caps[CAP_TO_INDEX(CAP_SYS_ADMIN)].effective |= CAP_TO_MASK(CAP_SYS_ADMIN);
	ASSERT_EQ(0, syscall(__NR_capset, &hdr, caps));
	EXPECT_EQ(0, attach_mount(self->mntns, tree, "/"));
	close(tree);
}
#endif

struct test {
	void (*setup)(struct __test_metadata *metadata, struct test_state *self);
	void (*payload)(struct __test_metadata *metadata, struct test_state *self);
	int timeout;
};

static const struct test tests[] = {
	[0x01] = { setup_peer, test_helper_view, LAUNCH_TIMEOUT_SEC },
	[0x02] = { setup_peer, test_helper_state, LAUNCH_TIMEOUT_SEC },
	[0x03] = { setup_peer, test_helper_status, LAUNCH_TIMEOUT_SEC },
	[0x04] = { setup_peer, test_runfd_view, LAUNCH_TIMEOUT_SEC },
	[0x05] = { setup_peer, test_runfd_state, LAUNCH_TIMEOUT_SEC },
	[0x06] = { setup_peer, test_runfd_status, LAUNCH_TIMEOUT_SEC },
#ifdef __NR_runfd
	[0x07] = { setup_root, test_relative_mount },
	[0x08] = { setup_root, test_second_root },
	[0x09] = { setup_root, test_absolute_target },
	[0x0a] = { setup_root, test_private_roots, LAUNCH_TIMEOUT_SEC },
	[0x0b] = { setup_source, test_source_restrictions },
	[0x0c] = { setup_source, test_shared_clone },
	[0x0d] = { setup_source, test_staged_mount },
	[0x0e] = { setup_autokill, test_before_launch },
	[0x0f] = { setup_autokill, test_live_pidns, LAUNCH_TIMEOUT_SEC },
	[0x10] = { setup_autokill, test_join_pidns, LAUNCH_TIMEOUT_SEC },
	[0x11] = { setup_autokill, test_dead_run, LAUNCH_TIMEOUT_SEC },
	[0x12] = { setup_maps, test_invalid_gid, LAUNCH_TIMEOUT_SEC },
	[0x13] = { setup_maps, test_replace_uid, LAUNCH_TIMEOUT_SEC },
	[0x14] = { setup_maps, test_separate_maps, LAUNCH_TIMEOUT_SEC },
	[0x15] = { setup_maps, test_deny_setgroups, LAUNCH_TIMEOUT_SEC },
	[0x16] = { setup_root, test_require_binding },
	[0x17] = { setup_root, test_rebind },
	[0x18] = { setup_root, test_retry_binding },
	[0x19] = { setup_source, test_late_binding },
	[0x1a] = { setup_autokill, test_private_uts, LAUNCH_TIMEOUT_SEC },
	[0x1b] = { setup_autokill, test_shared_uts, LAUNCH_TIMEOUT_SEC },
	[0x1c] = { setup_autokill, test_invalid_share, LAUNCH_TIMEOUT_SEC },
	[0x1d] = { setup_autokill, test_late_share, LAUNCH_TIMEOUT_SEC },
	[0x1e] = { setup_autokill, test_autokill, LAUNCH_TIMEOUT_SEC },
	[0x1f] = { setup_autokill, test_duplicate_close, LAUNCH_TIMEOUT_SEC },
	[0x20] = { setup_no_autokill, test_last_close, LAUNCH_TIMEOUT_SEC },
	[0x21] = { setup_autokill, test_namespace_close, LAUNCH_TIMEOUT_SEC },
	[0x22] = { setup_root, test_unknown_flags },
	[0x23] = { setup_root, test_cloexec },
	[0x24] = { setup_root, test_zero_type },
	[0x25] = { setup_root, test_unknown_ioctl },
	[0x26] = { setup_root, test_retry_launch, LAUNCH_TIMEOUT_SEC },
	[0x27] = { setup_autokill, test_clone_flags },
	[0x28] = { setup_autokill, test_clone_fds },
	[0x29] = { setup_autokill, test_clone_size },
	[0x2a] = { setup_autokill, test_signal_before },
	[0x2b] = { setup_autokill, test_signal_live, LAUNCH_TIMEOUT_SEC },
	[0x2c] = { setup_autokill, test_signal_group, LAUNCH_TIMEOUT_SEC },
	[0x2d] = { setup_autokill, test_signal_after, LAUNCH_TIMEOUT_SEC },
	[0x2e] = { setup_autokill, test_repeat_status, LAUNCH_TIMEOUT_SEC },
	[0x2f] = { setup_autokill, test_status_after_wait, LAUNCH_TIMEOUT_SEC },
	[0x30] = { setup_autokill, test_killed_status, LAUNCH_TIMEOUT_SEC },
	[0x31] = { setup_autokill, test_persistent_hangup, LAUNCH_TIMEOUT_SEC },
	[0x32] = { setup_autokill, test_count_mounts, LAUNCH_TIMEOUT_SEC },
	[0x33] = { setup_autokill, test_init_mount, LAUNCH_TIMEOUT_SEC },
	[0x34] = { setup_autokill, test_join_mount, LAUNCH_TIMEOUT_SEC },
	[0x35] = { setup_autokill, test_private_mount, LAUNCH_TIMEOUT_SEC },
	[0x36] = { setup_root, test_tmpfs_owner, LAUNCH_TIMEOUT_SEC },
	[0x37] = { setup_root, test_ramfs_owner, LAUNCH_TIMEOUT_SEC },
	[0x38] = { setup_root, test_devpts_owner, LAUNCH_TIMEOUT_SEC },
	[0x39] = { setup_root, test_mqueue_ipc, LAUNCH_TIMEOUT_SEC },
	[0x3a] = { setup_autokill, test_shared_ipc, LAUNCH_TIMEOUT_SEC },
	[0x3b] = { setup_autokill, test_shared_net, LAUNCH_TIMEOUT_SEC },
	[0x3c] = { setup_autokill, test_shared_cgroup, LAUNCH_TIMEOUT_SEC },
	[0x3d] = { setup_autokill, test_shared_time, LAUNCH_TIMEOUT_SEC },
	[0x3e] = { setup_autokill, test_concurrent_init, LAUNCH_TIMEOUT_SEC },
	[0x3f] = { setup_autokill, test_concurrent_join, LAUNCH_TIMEOUT_SEC },
	[0x40] = { setup_root, test_concurrent_retry, LAUNCH_TIMEOUT_SEC },
	[0x41] = { setup_root, test_clone_authority },
	[0x42] = { setup_source, test_shared_target },
	[0x43] = { setup_source, test_locked_tree, LAUNCH_TIMEOUT_SEC },
	[0x44] = { setup_source, test_detached_peers },
	[0x45] = { setup_maps, test_map_credentials, LAUNCH_TIMEOUT_SEC },
	[0x46] = { setup_root, test_bind_credentials },
	[0x47] = { setup_source, test_import_authority },
#endif
};

static struct __test_metadata metadata[ARRAY_SIZE(tests)];

static void teardown(bool in_parent __maybe_unused, struct __test_metadata *_metadata,
		     void *data, const void *variant __maybe_unused)
{
	struct test_state *self = data;

	_metadata->teardown_fn = NULL;
	/* Do not carry a failed payload assertion into teardown assertions. */
	_metadata->trigger = 0;
	if (self->peer_gate[1] >= 0) {
		int ret;

		close(self->peer_gate[1]);
		ret = pthread_join(self->peer, NULL);
		close(self->peer_gate[0]);
		ASSERT_EQ(0, ret) TH_LOG("pthread_join: %s", strerror(ret));
	}
	if (self->gate >= 0)
		close(self->gate);
	if (self->init > 0) {
		int status = reap(self->init, self->pidfd, INIT_TIMEOUT_MS);

		expect_init_exit(_metadata, status, INIT_EXIT_STATUS);
	}
	if (self->root >= 0)
		close(self->root);
	if (self->mntns >= 0)
		close(self->mntns);
	if (self->userns >= 0)
		close(self->userns);
	if (self->runfd >= 0)
		close(self->runfd);
	if (self->source >= 0)
		close(self->source);
}

static void run_test(struct __test_metadata *_metadata,
		     struct __fixture_variant_metadata *variant __maybe_unused)
{
	const struct test *test = &tests[_metadata - metadata];
	struct test_state state = {
		.peer_gate = { -1, -1 }, .gate = -1, .runfd = -1,
		.mntns = -1, .root = -1, .source = -1, .userns = -1,
	};
	int ret = become_unprivileged();

	if (ret == -EPERM)
		SKIP(return, "cannot obtain an unprivileged manager");
	ASSERT_EQ(0, ret);
	test->setup(_metadata, &state);
	if (_metadata->exit_code != KSFT_PASS)
		return;
	_metadata->self = &state;
	_metadata->teardown_fn = teardown;
	test->payload(_metadata, &state);
	teardown(false, _metadata, &state, NULL);
}

int main(int argc, char **argv)
{
	static struct __fixture_metadata fixtures[ARRAY_SIZE(tests)];
	static char ids[ARRAY_SIZE(tests)][sizeof("0x00")];
	static const char format[] = "%-4s   %-5s   %-9s   %s\n";
	bool list = argc == 2 && !strcmp(argv[1], "-l");
	unsigned int i;
	int arg;

	/* Each category is a kselftest fixture name. */
	for (arg = 1; arg < argc; arg++) {
		if (!strcmp(argv[arg], "-c"))
			argv[arg] = "-f";
		else if (!strcmp(argv[arg], "-h"))
			fprintf(stderr, "\t-c keyword  run category (see -l)\n");
	}

	if (nr_errata != ARRAY_SIZE(tests) - 1)
		ksft_exit_fail_msg("Mismatched test and errata counts\n");
	if (list)
		printf(format, "ID", "RUNFD", "CATEGORY", "TITLE");
	for (i = 1; i < ARRAY_SIZE(tests); i++) {
		const struct erratum *e = &errata[i];
		struct __test_metadata *t = &metadata[i];

		snprintf(ids[i], sizeof(ids[i]), "0x%02x", i);
		if (list) {
			printf(format, ids[i], e->runfd ? "YES" : "NO",
			       e->category, e->title);
			continue;
		}

		/* One fixture per ID keeps repeated categories in index order. */
		fixtures[i].name = e->category;
		t->fixture = &fixtures[i];
		t->name = ids[i];
		t->fn = run_test;
		t->termsig = -1;
		t->timeout = tests[i].timeout ?: TEST_TIMEOUT_DEFAULT;
		__register_fixture(t->fixture);
		__register_test(t);
	}
	return list ? KSFT_PASS : test_harness_run(argc, argv);
}
#else
int main(void)
{
	ksft_print_header();
	ksft_exit_skip("clone3() is required\n");
}
#endif
