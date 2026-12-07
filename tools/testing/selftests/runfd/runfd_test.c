// SPDX-License-Identifier: GPL-2.0-only
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <linux/mount.h>
#include <linux/nsfs.h>
#include <linux/runfd.h>
#include <linux/sched.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "../kselftest.h"

#if !defined(__NR_runfd) || !defined(__NR_clone3)
int main(void)
{
	ksft_print_header();
	ksft_exit_skip("runfd() and clone3() are required\n");
}
#else
#define TIMEOUT_MS 5000
#define CASE_TIMEOUT_MS 20000
#define CLEANUP_TIMEOUT_MS 5000
#define INIT_EXIT_STATUS 42
#define MAX_BOOT_THREADS 64
#define MAX_START_WINDOW_MS 1000

struct member {
	pid_t pid;
	int pidfd;
	int socket;
};

struct member_view {
	pid_t pid;
	uid_t uid;
	gid_t gid;
	int marker_error;
};

#define NS_PER_MS 1000000LL
#define NS_PER_SEC 1000000000LL

static long long now_ns(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ts.tv_sec * NS_PER_SEC + ts.tv_nsec;
}

static long long now_ms(void)
{
	return now_ns() / NS_PER_MS;
}

static int poll_wait(struct pollfd *pfd, int timeout_ms)
{
	long long deadline = now_ms() + timeout_ms;
	long long left;
	int ret;

	do {
		left = deadline - now_ms();
		ret = poll(pfd, 1, left > 0 ? left : 0);
	} while (ret < 0 && errno == EINTR);
	if (ret < 0)
		return -errno;
	return ret ? 0 : -ETIMEDOUT;
}

enum member_mode {
	MEMBER_EXIT,
	MEMBER_HOLD,
	MEMBER_HOLD_INIT,
};

static int member_main(int socket, enum member_mode mode)
{
	struct member_view view = { .pid = getpid(), .uid = geteuid(), .gid = getegid() };
	char byte;
	ssize_t n;

	if (access("/mnt/marker", F_OK) < 0)
		view.marker_error = errno;
	if (send(socket, &view, sizeof(view), MSG_NOSIGNAL) != (ssize_t)sizeof(view))
		return EXIT_FAILURE;
	if (mode == MEMBER_EXIT || (mode == MEMBER_HOLD_INIT && view.pid != 1))
		return EXIT_SUCCESS;
	do {
		n = recv(socket, &byte, sizeof(byte), 0);
	} while (n < 0 && errno == EINTR);
	return n == 0 ? INIT_EXIT_STATUS : EXIT_FAILURE;
}

static int member_observe(const struct member *m, struct member_view *view)
{
	struct pollfd pfd = { .fd = m->socket, .events = POLLIN };
	ssize_t n;
	int ret;

	ret = poll_wait(&pfd, TIMEOUT_MS);
	if (ret)
		return ret;
	n = recv(m->socket, view, sizeof(*view), MSG_DONTWAIT);
	if (n < 0)
		return -errno;
	return n == (ssize_t)sizeof(*view) ? 0 : -EPROTO;
}

static int member_check_view(const struct member_view *view, bool init, bool mounted)
{
	if ((init ? view->pid != 1 : view->pid <= 1) || view->uid || view->gid ||
	    view->marker_error != (mounted ? 0 : ENOENT)) {
		ksft_print_msg("%s in run: pid=%d uid=%u gid=%u /mnt/marker: %s\n",
			       init ? "init" : "joined child", view->pid, view->uid,
			       view->gid, strerror(view->marker_error));
		return -EPROTO;
	}
	return 0;
}

static int member_check(const struct member *m, bool init, bool mounted)
{
	struct member_view view;
	int ret = member_observe(m, &view);

	return ret ? ret : member_check_view(&view, init, mounted);
}

static int member_reap(struct member *m, int *status)
{
	struct pollfd pfd = { .fd = m->pidfd, .events = POLLIN };
	int ret;

	ret = poll_wait(&pfd, TIMEOUT_MS);
	if (ret)
		return ret;
	if (!(pfd.revents & POLLIN))
		return -EPROTO;
	do {
		ret = waitpid(m->pid, status, WNOHANG);
	} while (ret < 0 && errno == EINTR);
	if (ret < 0)
		return -errno;
	if (!ret)
		return -EPROTO;
	m->pid = 0;
	return 0;
}

static int member_expect_sigkill(struct member *m)
{
	int status;
	int ret = member_reap(m, &status);

	if (ret)
		return ret;
	return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL ? 0 : -EPROTO;
}

static int member_expect_alive(const struct member *m)
{
	struct pollfd pfd = { .fd = m->pidfd, .events = POLLIN };
	int ret = poll_wait(&pfd, 0);

	if (ret == -ETIMEDOUT)
		return 0;
	return ret ? ret : -EPROTO;
}

static int member_destroy(struct member *m)
{
	int ret = 0;
	int status;
	int err;

	if (m->socket >= 0) {
		close(m->socket);
		m->socket = -1;
	}
	if (m->pid) {
		if (syscall(__NR_pidfd_send_signal, m->pidfd, SIGKILL, NULL, 0) < 0 &&
		    errno != ESRCH)
			ret = -errno;
		err = member_reap(m, &status);
		if (!ret)
			ret = err;
	}
	if (m->pidfd >= 0) {
		close(m->pidfd);
		m->pidfd = -1;
	}
	return ret;
}

struct run {
	int fd;
	int uts;
	struct member init;
	struct member child;
};

static int run_create(struct run *r, unsigned int run_flags)
{
	int fd, flags;
	*r = (struct run) {
		.fd = -1,
		.uts = -1,
		.init = { .pidfd = -1, .socket = -1 },
		.child = { .pidfd = -1, .socket = -1 },
	};
	r->fd = syscall(__NR_runfd, run_flags);
	if (r->fd < 0)
		return -errno;
	flags = fcntl(r->fd, F_GETFD);
	if (flags < 0)
		return -errno;
	if (!(flags & FD_CLOEXEC))
		return -EPROTO;

	fd = syscall(__NR_runfd, CLONE_NEWUTS);
	if (fd < 0)
		return errno == EINVAL ? 0 : -errno;
	close(fd);
	return -EPROTO;
}

static int run_destroy(struct run *r)
{
	int child;
	int init;

	if (r->fd >= 0) {
		close(r->fd);
		r->fd = -1;
	}
	if (r->uts >= 0) {
		close(r->uts);
		r->uts = -1;
	}
	child = member_destroy(&r->child);
	init = member_destroy(&r->init);
	return child ? child : init;
}

static int run_map_ids(const struct run *r)
{
	struct userns_idmap_extent uid = { .lower_first = geteuid(), .count = 1 };
	struct userns_idmap_extent gid = { .lower_first = getegid() };
	struct userns_idmap ids = {
		.nr_uid_extents = 1,
		.nr_gid_extents = 1,
		.uid_extents = (uintptr_t)&uid,
		.gid_extents = (uintptr_t)&gid,
	};
	int ret = -EPROTO;
	int fd;

	fd = ioctl(r->fd, RUNFD_GET_NSFD, CLONE_NEWUSER);
	if (fd < 0)
		return -errno;
	if (ioctl(fd, NS_SET_IDMAP, &ids) != -1 || errno != EINVAL) {
		ksft_print_msg("NS_SET_IDMAP accepted a bad extent or did not return EINVAL\n");
		goto out;
	}
	gid.count = 1;
	if (ioctl(fd, NS_SET_IDMAP, &ids) < 0) {
		ret = -errno;
		ksft_print_msg("NS_SET_IDMAP retry: %s\n", strerror(-ret));
		goto out;
	}
	if (ioctl(fd, NS_SET_IDMAP, &ids) == -1 && errno == EPERM)
		ret = 0;
	else
		ksft_print_msg("NS_SET_IDMAP on an installed map did not return EPERM\n");
out:
	close(fd);
	return ret;
}

static int run_check_uts(const struct run *r, bool shared)
{
	struct stat target;
	struct stat host;
	int ret = 0;
	int fd;

	fd = ioctl(r->fd, RUNFD_GET_NSFD, CLONE_NEWUTS);
	if (fd < 0)
		return -errno;
	if (fstat(r->uts, &host) < 0 || fstat(fd, &target) < 0)
		ret = -errno;
	else if (shared != (host.st_dev == target.st_dev &&
			    host.st_ino == target.st_ino))
		ret = -EPROTO;
	close(fd);
	return ret;
}

static int run_setup(struct run *r)
{
	int ret = run_map_ids(r);

	if (ret)
		return ret;
	r->uts = open("/proc/self/ns/uts", O_RDONLY | O_CLOEXEC);
	if (r->uts < 0)
		return -errno;
	ret = run_check_uts(r, false);
	if (ret)
		return ret;
	if (ioctl(r->fd, RUNFD_SHARE_NSFD, r->uts) < 0)
		return -errno;
	return run_check_uts(r, true);
}

enum clone_progress {
	CLONE_PENDING,
	CLONE_ENTERED,
	CLONE_RETURNED,
};

struct clone_trace {
	long long begin_ns;
	long long end_ns;
	int result;
	enum clone_progress progress;
};

static int run_spawn(const struct run *r, struct member *m, enum member_mode mode,
		     int *error, struct clone_trace *trace)
{
	struct clone_args args = {
		.flags = CLONE_INTO_RUNFD | CLONE_PIDFD,
		.pidfd = (uintptr_t)&m->pidfd,
		.exit_signal = SIGCHLD,
		.runfd = r->fd,
	};
	int sockets[2];
	int ret;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) < 0)
		return -errno;
	if (trace) {
		trace->begin_ns = now_ns();
		__atomic_store_n(&trace->progress, CLONE_ENTERED, __ATOMIC_RELEASE);
	}
	ret = syscall(__NR_clone3, &args, sizeof(args));
	if (!ret) {
		close(sockets[0]);
		if (r->init.socket >= 0)
			close(r->init.socket);
		if (r->init.pidfd >= 0)
			close(r->init.pidfd);
		close(r->uts);
		close(r->fd);
		_exit(member_main(sockets[1], mode));
	}
	if (ret < 0)
		*error = errno;
	if (trace) {
		trace->end_ns = now_ns();
		trace->result = ret < 0 ? -*error : ret;
		__atomic_store_n(&trace->progress, CLONE_RETURNED, __ATOMIC_RELEASE);
	}
	if (ret > 0) {
		m->pid = ret;
		m->socket = sockets[0];
	} else {
		m->pidfd = -1;
		close(sockets[0]);
	}
	close(sockets[1]);
	return 0;
}

static int run_tmpfs(const struct run *r)
{
	int tree;
	int fs;

	fs = syscall(__NR_fsopen, "tmpfs", FSOPEN_CLOEXEC);
	if (fs < 0)
		return -errno;
	if (syscall(__NR_fsconfig, fs, FSCONFIG_SET_RUNFD, NULL, NULL, r->fd) < 0 ||
	    syscall(__NR_fsconfig, fs, FSCONFIG_CMD_CREATE, NULL, NULL, 0) < 0) {
		tree = -errno;
	} else {
		tree = syscall(__NR_fsmount, fs, FSMOUNT_CLOEXEC, 0);
		if (tree < 0)
			tree = -errno;
	}
	close(fs);
	return tree;
}

static int run_mount(struct run *r, bool root, int *error)
{
	unsigned int flags = MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_MNTNS;
	const char *target = root ? "/" : "mnt";
	int ret = 0;
	int marker;
	int tree;
	int ns;

	tree = run_tmpfs(r);
	if (tree < 0)
		return tree;
	if (root) {
		if (mkdirat(tree, "mnt", 0755) < 0)
			ret = -errno;
	} else {
		marker = openat(tree, "marker", O_CREAT | O_EXCL | O_WRONLY, 0644);
		if (marker < 0)
			ret = -errno;
		else
			close(marker);
	}
	if (ret)
		goto out;
	ns = ioctl(r->fd, RUNFD_GET_NSFD, CLONE_NEWNS);
	if (ns < 0) {
		ret = -errno;
		goto out;
	}
	if (syscall(__NR_move_mount, tree, "", ns, target, flags) < 0)
		*error = errno;
	close(ns);
out:
	close(tree);
	return ret;
}

static int run_start_autokill(struct run *r)
{
	int error = 0;
	int ret;

	ret = run_create(r, RUNFD_AUTOKILL);
	if (!ret)
		ret = run_setup(r);
	if (!ret)
		ret = run_mount(r, true, &error);
	if (!ret && !error)
		ret = run_spawn(r, &r->init, MEMBER_HOLD, &error, NULL);
	if (ret || error)
		return ret ? ret : -error;
	return member_check(&r->init, true, false);
}

static int run_check_autokill(void *arg __maybe_unused)
{
	struct run r;
	int cleanup, dupfd, ret;

	ret = run_start_autokill(&r);
	if (ret)
		goto out;

	dupfd = dup(r.fd);
	if (dupfd < 0) {
		ret = -errno;
		goto out;
	}
	close(r.fd);
	r.fd = dupfd;
	if (syscall(__NR_pidfd_send_signal, r.fd, 0, NULL, 0) < 0) {
		ret = -errno;
		goto out;
	}
	close(r.fd);
	r.fd = -1;
	ret = member_expect_sigkill(&r.init);
out:
	cleanup = run_destroy(&r);
	return ret ? ret : cleanup;
}

enum phase {
	NO_ROOT, ROOT_READY, ROOT_WITH_CHILD_MOUNT, LIVE, LIVE_WITH_CHILD_MOUNT,
	EXITING, EXITED, KILLED,
};

static const char * const phase_name[] = {
	[NO_ROOT] = "no root",
	[ROOT_READY] = "root ready",
	[ROOT_WITH_CHILD_MOUNT] = "root and child mount ready",
	[LIVE] = "init live",
	[LIVE_WITH_CHILD_MOUNT] = "init live with child mount",
	[EXITING] = "PID namespace teardown",
	[EXITED] = "init exited",
	[KILLED] = "init killed",
};

struct run_view {
	int pidns_error;
	int signal_error;
	int status_error;
	short events;
	uint32_t status;
};

static int run_observe(const struct run *r, struct run_view *view)
{
	struct pollfd pfd = { .fd = r->fd, .events = POLLIN };
	int ns;

	*view = (struct run_view) {};
	ns = ioctl(r->fd, RUNFD_GET_NSFD, CLONE_NEWPID);
	if (ns < 0)
		view->pidns_error = errno;
	else
		close(ns);
	if (syscall(__NR_pidfd_send_signal, r->fd, 0, NULL, 0) < 0)
		view->signal_error = errno;
	if (ioctl(r->fd, RUNFD_GET_EXIT_STATUS, &view->status) < 0)
		view->status_error = errno;
	if (poll(&pfd, 1, 0) < 0)
		return -errno;
	view->events = pfd.revents;
	return 0;
}

static int run_check(const struct run *r, enum phase phase)
{
	uint32_t status = phase == KILLED ? SIGKILL : INIT_EXIT_STATUS << 8;
	bool live = phase == LIVE || phase == LIVE_WITH_CHILD_MOUNT;
	bool dead = phase == EXITED || phase == KILLED;
	int status_error = dead ? 0 : EAGAIN;
	int ns_error = live ? 0 : ESRCH;
	struct run_view view;
	int ret;

	ret = run_check_uts(r, true);
	if (ret) {
		ksft_print_msg("%s: shared UTS lookup: %s\n",
			       phase_name[phase], strerror(-ret));
		return ret;
	}
	ret = run_observe(r, &view);
	if (ret)
		return ret;
	if (view.pidns_error != ns_error || view.signal_error != ns_error ||
	    view.status_error != status_error || view.events != (dead ? POLLHUP : 0) ||
	    (dead && view.status != status)) {
		ksft_print_msg("%s: pidns=%s signal(0)=%s poll=%#x status=%s (%#x)\n",
			       phase_name[phase], strerror(view.pidns_error),
			       strerror(view.signal_error), view.events,
			       strerror(view.status_error), view.status);
		return -EPROTO;
	}
	return 0;
}

static int run_stop(struct run *r, bool force, int *error)
{
	struct pollfd pfd = { .fd = r->fd };
	int ret;

	if (force) {
		if (syscall(__NR_pidfd_send_signal, r->fd, SIGKILL, NULL, 0) < 0) {
			*error = errno;
			return 0;
		}
	} else {
		struct member joiner = { .pidfd = -1, .socket = -1 };
		int join_error = 0;
		struct pollfd child = { .events = POLLIN };
		int spawn_error = 0;
		int status;

		ret = run_spawn(r, &r->child, MEMBER_HOLD, &spawn_error, NULL);
		if (ret || spawn_error)
			return ret ? ret : -spawn_error;
		ret = close(r->init.socket);
		r->init.socket = -1;
		if (ret < 0)
			return -errno;
		child.fd = r->child.pidfd;
		ret = poll_wait(&child, TIMEOUT_MS);
		if (ret)
			return ret;
		if (!(child.revents & POLLIN))
			return -EPROTO;
		/* The unreaped child keeps the namespace in teardown. */
		ret = run_check(r, EXITING);
		if (ret)
			return ret;
		ret = run_spawn(r, &joiner, MEMBER_EXIT, &join_error, NULL);
		if (ret)
			return ret;
		if (!join_error) {
			member_destroy(&joiner);
			return -EPROTO;
		}
		if (join_error != ESRCH) {
			ksft_print_msg("join during teardown: %s\n", strerror(join_error));
			return -EPROTO;
		}
		ret = member_reap(&r->child, &status);
		if (ret)
			return ret;
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)
			return -EPROTO;
		ret = member_destroy(&r->child);
		if (ret)
			return ret;
	}
	ret = poll_wait(&pfd, TIMEOUT_MS);
	if (ret)
		return ret;
	return pfd.revents & POLLHUP ? 0 : -EPROTO;
}

static int run_clone(struct run *r, bool mounted, int *error)
{
	struct member *m = r->init.pid ? &r->child : &r->init;
	int ret;

	ret = run_spawn(r, m, m == &r->init ? MEMBER_HOLD : MEMBER_EXIT, error, NULL);
	if (ret || *error || m != &r->init)
		return ret;
	ret = member_check(m, true, mounted);
	if (ret)
		ksft_print_msg("read init report: %s\n", strerror(-ret));
	return ret;
}

static int run_share_uts(struct run *r, bool arg __maybe_unused, int *error)
{
	if (ioctl(r->fd, RUNFD_SHARE_NSFD, r->uts) < 0)
		*error = errno;
	return 0;
}

static int member_check_exit(struct member *m)
{
	int status;
	int ret;

	ret = member_reap(m, &status);
	if (ret)
		return ret;
	if (!WIFEXITED(status) || WEXITSTATUS(status))
		return -EPROTO;
	return member_destroy(m);
}

static int run_join(struct run *r, bool mounted, int *error)
{
	int ret;

	ret = run_spawn(r, &r->child, MEMBER_EXIT, error, NULL);
	if (ret || *error)
		return ret;
	ret = member_check(&r->child, false, mounted);
	return ret ? ret : member_check_exit(&r->child);
}

static int controller_send_run(int sock, struct run *r, bool transfer)
{
	int fds[] = { r->init.pidfd, r->init.socket, r->fd };
	size_t len = (transfer ? 3 : 2) * sizeof(*fds);
	union {
		char buf[CMSG_SPACE(sizeof(fds))];
		struct cmsghdr align;
	} control = {};
	struct iovec iov = { .iov_base = &r->init.pid, .iov_len = sizeof(pid_t) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = control.buf,
		.msg_controllen = CMSG_LEN(len),
	};
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	ssize_t n;

	cmsg->cmsg_len = CMSG_LEN(len);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	memcpy(CMSG_DATA(cmsg), fds, len);
	n = sendmsg(sock, &msg, MSG_NOSIGNAL);
	if (n < 0)
		return -errno;
	return n == (ssize_t)sizeof(pid_t) ? 0 : -EPROTO;
}

static int controller_recv_run(int sock, struct run *r, bool transfer)
{
	struct pollfd pfd = { .fd = sock, .events = POLLIN };
	int fds[3];
	union {
		char buf[CMSG_SPACE(sizeof(fds))];
		struct cmsghdr align;
	} control;
	pid_t pid;
	struct iovec iov = { .iov_base = &pid, .iov_len = sizeof(pid) };
	struct msghdr msg = {
		.msg_iov = &iov,
		.msg_iovlen = 1,
		.msg_control = control.buf,
		.msg_controllen = CMSG_LEN(sizeof(fds)),
	};
	struct cmsghdr *cmsg;
	size_t len, i;
	ssize_t n;
	int ret;

	ret = poll_wait(&pfd, TIMEOUT_MS);
	if (ret)
		return ret;
	n = recvmsg(sock, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
	if (n < 0)
		return -errno;
	cmsg = CMSG_FIRSTHDR(&msg);
	if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS ||
	    cmsg->cmsg_len < CMSG_LEN(0) || cmsg->cmsg_len > CMSG_LEN(sizeof(fds)))
		return -EPROTO;

	len = cmsg->cmsg_len - CMSG_LEN(0);
	memcpy(fds, CMSG_DATA(cmsg), len);
	if (n != (ssize_t)sizeof(pid) || pid <= 0 ||
	    (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) ||
	    len != (transfer ? 3 : 2) * sizeof(*fds)) {
		for (i = 0; i < len / sizeof(*fds); i++)
			close(fds[i]);
		return -EPROTO;
	}

	r->init = (struct member) { .pid = pid, .pidfd = fds[0], .socket = fds[1] };
	if (transfer)
		r->fd = fds[2];
	return 0;
}

static void controller_hold_run(int sock, bool transfer)
{
	struct run r;
	int ret;

	ret = run_start_autokill(&r);
	if (!ret)
		ret = controller_send_run(sock, &r, transfer);
	if (ret) {
		ksft_print_msg("controller setup: %s\n", strerror(-ret));
		run_destroy(&r);
		fflush(stdout);
		_exit(KSFT_FAIL);
	}

	for (;;)
		pause();
}

static int run_check_controller_death(void *arg)
{
	struct member controller = { .pidfd = -1, .socket = -1 };
	struct clone_args args = {
		.flags = CLONE_PIDFD,
		.pidfd = (uintptr_t)&controller.pidfd,
		.exit_signal = SIGCHLD,
	};
	struct run r = {
		.fd = -1,
		.uts = -1,
		.init = { .pidfd = -1, .socket = -1 },
		.child = { .pidfd = -1, .socket = -1 },
	};
	bool transfer = *(bool *)arg;
	int sockets[2];
	int error = 0;
	int cleanup;
	int ret;

	/* Adopt PID 1 so its exit status can be checked after controller death. */
	if (prctl(PR_SET_CHILD_SUBREAPER, 1) < 0)
		return -errno;
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets) < 0)
		return -errno;
	ret = syscall(__NR_clone3, &args, sizeof(args));
	if (!ret) {
		close(sockets[0]);
		controller_hold_run(sockets[1], transfer);
	}
	if (ret < 0) {
		ret = -errno;
		close(sockets[0]);
		close(sockets[1]);
		return ret;
	}
	close(sockets[1]);
	controller.pid = ret;
	controller.socket = sockets[0];

	/* Keep the socket open independently of the runfd to rule out EOF. */
	ret = controller_recv_run(controller.socket, &r, transfer);
	if (ret) {
		ksft_print_msg("receive controller handoff: %s\n", strerror(-ret));
		goto out;
	}
	ret = member_expect_alive(&r.init);
	if (ret) {
		ksft_print_msg("PID 1 not live before controller death\n");
		goto out;
	}
	if (syscall(__NR_pidfd_send_signal, controller.pidfd, SIGKILL, NULL, 0) < 0) {
		ret = -errno;
		goto out;
	}
	ret = member_expect_sigkill(&controller);
	if (ret) {
		ksft_print_msg("wait for controller SIGKILL: %s\n", strerror(-ret));
		goto out;
	}

	if (transfer) {
		ret = run_join(&r, false, &error);
		if (ret || error) {
			ret = ret ? ret : -error;
			ksft_print_msg("join after controller death: %s\n", strerror(-ret));
			goto out;
		}
		ret = member_expect_alive(&r.init);
		if (ret) {
			ksft_print_msg("PID 1 not live before final close\n");
			goto out;
		}
		close(r.fd);
		r.fd = -1;
	}
	ret = member_expect_sigkill(&r.init);
	if (ret)
		ksft_print_msg("wait for PID 1 SIGKILL: %s\n", strerror(-ret));

out:
	cleanup = member_destroy(&controller);
	if (!ret)
		ret = cleanup;
	cleanup = run_destroy(&r);
	return ret ? ret : cleanup;
}

/* Keep fixture errors separate from the syscall result the edge checks. */
struct action {
	const char *name;
	int (*apply)(struct run *r, bool arg, int *error);
	bool arg;
};

static const struct action install_root = { "mount(/)", run_mount, true };
static const struct action mount_child = { "mount(/mnt)", run_mount, false };
static const struct action clone_init = { "clone3(CLONE_INTO_RUNFD)", run_clone, false };
static const struct action clone_init_mounted = { "clone3(CLONE_INTO_RUNFD)", run_clone, true };
static const struct action share_uts = { "share_ns(UTS)", run_share_uts, false };
static const struct action join = { "join(marker=absent)", run_join, false };
static const struct action join_mounted = { "join(marker=present)", run_join, true };
static const struct action exit_init = { "exit(init)", run_stop, false };
static const struct action kill_init = { "signal(SIGKILL)", run_stop, true };

struct transition {
	enum phase from;
	enum phase to;
	const struct action *action;
	int error;
};

static const struct transition lifecycle[] = {
	{ NO_ROOT, NO_ROOT, &clone_init, ENOENT },
	{ NO_ROOT, NO_ROOT, &mount_child, ENOENT },
	{ NO_ROOT, ROOT_READY, &install_root, 0 },
	{ ROOT_READY, ROOT_READY, &install_root, EBUSY },
	{ ROOT_READY, ROOT_WITH_CHILD_MOUNT, &mount_child, 0 },
	{ ROOT_READY, LIVE, &clone_init, 0 },
	{ ROOT_WITH_CHILD_MOUNT, LIVE_WITH_CHILD_MOUNT, &clone_init_mounted, 0 },
	{ LIVE, LIVE, &share_uts, EBUSY },
	{ LIVE, LIVE, &join, 0 },
	{ LIVE, LIVE_WITH_CHILD_MOUNT, &mount_child, 0 },
	{ LIVE_WITH_CHILD_MOUNT, LIVE_WITH_CHILD_MOUNT, &share_uts, EBUSY },
	{ LIVE_WITH_CHILD_MOUNT, LIVE_WITH_CHILD_MOUNT, &join_mounted, 0 },
	{ LIVE_WITH_CHILD_MOUNT, EXITED, &exit_init, 0 },
	{ LIVE_WITH_CHILD_MOUNT, KILLED, &kill_init, 0 },
	{ EXITED, EXITED, &clone_init, ESRCH },
	{ EXITED, EXITED, &share_uts, EBUSY },
	{ KILLED, KILLED, &clone_init, ESRCH },
	{ KILLED, KILLED, &share_uts, EBUSY },
};

/*
 * A seed selects the walk: its mixed-radix digits pick the edge at each
 * fork, and it seeds the self-loop order. Seeds below NR_PATHS enumerate
 * every path: two orders to mount /mnt and start init, times exit or kill.
 */
#define NR_PATHS 4

struct boot_config {
	unsigned int threads;
	unsigned int window_ms;
};

struct boot_sample {
	unsigned int delay_ms;
	struct clone_trace call;
};

struct boot_trace {
	long long epoch_ns;
	struct boot_sample samples[MAX_BOOT_THREADS];
};

struct boot_gate {
	int fd;
	bool start;
	long long epoch_ns;
};

struct boot_worker {
	pthread_t thread;
	const struct run *run;
	const struct boot_gate *gate;
	struct boot_sample *sample;
	struct member child;
	int result;
};

struct model {
	enum phase phase;
	unsigned int path;
	uint32_t rand;
	struct boot_config boot;
	struct boot_trace boot_trace;
	const struct transition *trace[ARRAY_SIZE(lifecycle)];
	unsigned int count;
};

/* The ISO C sample rand(), so that a seed replays the same on every libc. */
static unsigned int model_rand(uint32_t *state, unsigned int n)
{
	*state = *state * 1103515245 + 12345;
	return (*state >> 16) % n;
}

static void *boot_clone(void *arg)
{
	struct boot_worker *w = arg;
	const struct boot_gate *gate = w->gate;
	struct timespec deadline;
	long long target;
	int error = 0;
	ssize_t n;
	char byte;
	int ret;

	do {
		n = read(gate->fd, &byte, 1);
	} while (n < 0 && errno == EINTR);
	if (n) {
		w->result = n < 0 ? -errno : -EPROTO;
		return NULL;
	}
	if (!__atomic_load_n(&gate->start, __ATOMIC_ACQUIRE))
		return NULL;

	if (w->sample->delay_ms) {
		target = gate->epoch_ns + w->sample->delay_ms * NS_PER_MS;
		deadline.tv_sec = target / NS_PER_SEC;
		deadline.tv_nsec = target % NS_PER_SEC;
		do {
			ret = clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &deadline, NULL);
		} while (ret == EINTR);
		if (ret) {
			w->result = -ret;
			return NULL;
		}
	}

	ret = run_spawn(w->run, &w->child, MEMBER_HOLD_INIT, &error,
			&w->sample->call);
	w->result = ret ? ret : -error;
	return NULL;
}

static int boot_check_member(struct run *r, struct member *child, bool mounted)
{
	struct member_view view;
	bool init;
	int ret;

	ret = member_observe(child, &view);
	if (ret)
		return ret;
	init = view.pid == 1;
	ret = member_check_view(&view, init, mounted);
	if (ret)
		return ret;
	if (!init)
		return member_check_exit(child);
	if (r->init.pid) {
		ksft_print_msg("bootstrap: more than one PID 1\n");
		return -EPROTO;
	}
	r->init = *child;
	*child = (struct member) { .pidfd = -1, .socket = -1 };
	return 0;
}

static int boot_run(struct model *m, struct run *r, bool mounted)
{
	struct boot_worker workers[MAX_BOOT_THREADS];
	struct boot_gate gate = {};
	unsigned int i, started;
	int pipefd[2];
	int ret = 0;

	if (pipe2(pipefd, O_CLOEXEC) < 0)
		return -errno;
	gate.fd = pipefd[0];
	for (started = 0; started < m->boot.threads; started++) {
		struct boot_worker *w = &workers[started];

		*w = (struct boot_worker) {
			.run = r,
			.gate = &gate,
			.sample = &m->boot_trace.samples[started],
			.child = { .pidfd = -1, .socket = -1 },
		};
		ret = -pthread_create(&w->thread, NULL, boot_clone, w);
		if (ret)
			break;
	}
	if (!ret) {
		gate.epoch_ns = now_ns();
		m->boot_trace.epoch_ns = gate.epoch_ns;
		__atomic_store_n(&gate.start, true, __ATOMIC_RELEASE);
	}
	close(pipefd[1]);
	for (i = 0; i < started; i++) {
		int err = pthread_join(workers[i].thread, NULL);

		if (err) {
			ksft_print_msg("bootstrap thread join: %s\n", strerror(err));
			fflush(stdout);
			_exit(KSFT_FAIL);
		}
	}
	close(gate.fd);
	if (gate.start) {
		for (i = 0; i < started; i++) {
			struct boot_worker *w = &workers[i];
			int err = w->result;

			if (!err)
				err = boot_check_member(r, &w->child, mounted);
			if (err) {
				ksft_print_msg("bootstrap worker %u: %s\n", i, strerror(-err));
				if (!ret)
					ret = err;
			}
		}
		if (!ret && !r->init.pid) {
			ksft_print_msg("bootstrap: no PID 1\n");
			ret = -EPROTO;
		}
	}
	for (i = 0; i < started; i++) {
		int err = member_destroy(&workers[i].child);

		if (err) {
			ksft_print_msg("bootstrap worker %u cleanup: %s\n", i, strerror(-err));
			if (!ret)
				ret = err;
		}
	}
	return ret;
}

static int model_step(struct model *m, struct run *r, const struct transition *edge)
{
	int error = 0;
	int ret;

	if (m->count == ARRAY_SIZE(m->trace))
		return -ELOOP;
	m->trace[m->count] = edge;
	__atomic_store_n(&m->count, m->count + 1, __ATOMIC_RELEASE);
	if (m->boot.threads && !edge->error && edge->action->apply == run_clone)
		ret = boot_run(m, r, edge->action->arg);
	else
		ret = edge->action->apply(r, edge->action->arg, &error);
	if (ret) {
		ksft_print_msg("%s: %s\n", edge->action->name, strerror(-ret));
		return ret;
	}
	if (error != edge->error) {
		ksft_print_msg("%s: expected %s, got %s\n", edge->action->name,
			       strerror(edge->error), strerror(error));
		return error ? -error : -EPROTO;
	}
	ret = run_check(r, edge->to);
	if (ret || edge->error)
		return ret;
	m->phase = edge->to;
	return 0;
}

static int model_walk(struct model *m, struct run *r)
{
	int ret;

	ret = run_check(r, m->phase);
	while (!ret) {
		const struct transition *loops[ARRAY_SIZE(lifecycle)];
		const struct transition *next[ARRAY_SIZE(lifecycle)];
		unsigned int nr_loops = 0;
		unsigned int nr_next = 0;
		unsigned int i;

		for (i = 0; i < ARRAY_SIZE(lifecycle); i++) {
			const struct transition *edge = &lifecycle[i];

			if (edge->from != m->phase)
				continue;
			if (edge->from == edge->to)
				loops[nr_loops++] = edge;
			else
				next[nr_next++] = edge;
		}

		/* Exercise every self-loop in random order before advancing. */
		while (nr_loops) {
			i = model_rand(&m->rand, nr_loops);
			ret = model_step(m, r, loops[i]);
			if (ret)
				return ret;
			loops[i] = loops[--nr_loops];
		}
		if (!nr_next)
			break;
		i = m->path % nr_next;
		m->path /= nr_next;
		ret = model_step(m, r, next[i]);
	}
	return ret;
}

static int model_run(struct model *m, struct run *r)
{
	uint32_t observed;
	int status;
	int ret;

	ret = model_walk(m, r);
	if (!ret) {
		if (m->phase != EXITED && m->phase != KILLED)
			ret = -EPROTO;
		else
			ret = member_reap(&r->init, &status);
		if (!ret && m->phase == EXITED &&
		    (!WIFEXITED(status) || WEXITSTATUS(status) != INIT_EXIT_STATUS))
			ret = -EPROTO;
		if (!ret && m->phase == KILLED &&
		    (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL))
			ret = -EPROTO;
		if (!ret && ioctl(r->fd, RUNFD_GET_EXIT_STATUS, &observed) < 0)
			ret = -errno;
		if (!ret && observed != (uint32_t)status)
			ret = -EPROTO;
		if (ret)
			ksft_print_msg("reap init: %s\n", strerror(-ret));
	}
	return ret;
}

static void model_print_trace(const struct model *m, unsigned int seed)
{
	unsigned int i;

	if (!m->count)
		return;
	ksft_print_msg("seed %u: ", seed);
	for (i = 0; i < m->count; i++) {
		const struct transition *edge = m->trace[i];

		printf("%s%s", i ? ", " : "", edge->action->name);
		if (edge->error)
			printf(" [expect %s]", strerror(edge->error));
	}
	putchar('\n');
}

static void boot_print_trace(const struct model *m, bool failed)
{
	const struct boot_trace *trace = &m->boot_trace;
	unsigned int completed = 0, overlaps = 0;
	unsigned int i, j;

	for (i = 0; i < m->boot.threads; i++) {
		const struct boot_sample *sample = &trace->samples[i];
		const struct clone_trace *call = &sample->call;
		long long begin;

		switch (__atomic_load_n(&call->progress, __ATOMIC_ACQUIRE)) {
		case CLONE_PENDING:
			if (failed)
				ksft_print_msg("worker %u: delay=%u ms, not entered\n",
					       i, sample->delay_ms);
			break;
		case CLONE_ENTERED:
			begin = call->begin_ns - trace->epoch_ns;
			ksft_print_msg("worker %u: delay=%u ms, entered at %lld ns\n",
				       i, sample->delay_ms, begin);
			break;
		case CLONE_RETURNED:
			completed++;
			begin = call->begin_ns - trace->epoch_ns;
			if (failed)
				ksft_print_msg("worker %u: +%u ms, [%lld, %lld] ns, ret=%d\n",
					       i, sample->delay_ms, begin,
					       call->end_ns - trace->epoch_ns, call->result);
			for (j = 0; j < i; j++) {
				const struct clone_trace *other = &trace->samples[j].call;

				if (__atomic_load_n(&other->progress, __ATOMIC_ACQUIRE) ==
				    CLONE_RETURNED && call->begin_ns < other->end_ns &&
				    other->begin_ns < call->end_ns)
					overlaps++;
			}
			break;
		}
	}
	ksft_print_msg("bootstrap: %u/%u calls returned, %u overlapping pairs\n",
		       completed, m->boot.threads, overlaps);
}

static int model_case(void *arg)
{
	struct model *m = arg;
	struct run r;
	int cleanup;
	int ret;

	ret = run_create(&r, 0);
	if (!ret) {
		ret = run_setup(&r);
		if (ret)
			ksft_print_msg("set up IDs and UTS: %s\n", strerror(-ret));
	}
	if (!ret)
		ret = model_run(m, &r);
	cleanup = run_destroy(&r);
	if (cleanup)
		ksft_print_msg("cleanup failed: %s\n", strerror(-cleanup));
	return ret ? ret : cleanup;
}

static int reap_all(pid_t worker, int *status)
{
	long long deadline = now_ms() + CLEANUP_TIMEOUT_MS;
	const struct timespec delay = { .tv_nsec = 10000000 };
	int leaked = 0;
	pid_t pid;
	int st;

	for (;;) {
		pid = waitpid(-1, &st, WNOHANG);
		if (pid < 0 && errno == EINTR)
			continue;
		if (pid < 0)
			return errno == ECHILD ? leaked : -errno;
		if (pid == worker) {
			*status = st;
		} else if (pid) {
			leaked++;
		} else {
			if (now_ms() >= deadline)
				return -ETIMEDOUT;
			nanosleep(&delay, NULL);
		}
	}
}

static int run(int (*fn)(void *), void *arg)
{
	struct pollfd pfd = { .events = POLLIN };
	int status = 0;
	int leaked;
	pid_t worker;
	int ret;

	fflush(stdout);
	worker = fork();
	if (worker < 0)
		return -errno;
	if (!worker) {
		ret = setpgid(0, 0) < 0 ? -errno : fn(arg);
		if (ret)
			ksft_print_msg("case failed: %s\n", strerror(-ret));
		fflush(stdout);
		_exit(ret ? KSFT_FAIL : KSFT_PASS);
	}

	pfd.fd = syscall(__NR_pidfd_open, worker, 0);
	ret = pfd.fd < 0 ? -errno : poll_wait(&pfd, CASE_TIMEOUT_MS);
	if (ret == -ETIMEDOUT)
		ksft_print_msg("case timed out after %d ms\n", CASE_TIMEOUT_MS);
	else if (ret)
		ksft_print_msg("wait for case: %s\n", strerror(-ret));
	if (ret && kill(worker, SIGKILL) < 0)
		ksft_exit_fail_perror("kill case");
	if (kill(-worker, SIGKILL) < 0 && errno != ESRCH)
		ksft_exit_fail_perror("kill case process group");
	if (pfd.fd >= 0)
		close(pfd.fd);

	leaked = reap_all(worker, &status);
	if (leaked < 0)
		ksft_exit_fail_msg("reap case processes: %s\n",
				   strerror(-leaked));
	if (leaked) {
		ksft_print_msg("case left %d processes behind\n", leaked);
		if (!ret)
			ret = -EPROTO;
	}
	if (!ret && WIFSIGNALED(status)) {
		ksft_print_msg("case killed by signal %d\n", WTERMSIG(status));
		ret = -EPROTO;
	}
	if (!ret && WEXITSTATUS(status) != KSFT_PASS)
		ret = -EPROTO;
	return ret;
}

static void model_run_seed(struct model *m, unsigned int seed,
			   const struct boot_config *boot, unsigned int index)
{
	unsigned int i;
	uint32_t rand = seed;
	int ret;

	*m = (struct model) { .phase = NO_ROOT, .path = seed, .rand = seed };
	if (boot) {
		m->boot = *boot;
		for (i = 0; i < boot->threads; i++)
			m->boot_trace.samples[i].delay_ms = model_rand(&rand, boot->window_ms + 1);
		ksft_print_msg("parallel run %u: seed %u, threads %u, window %u ms\n",
			       index, seed, boot->threads, boot->window_ms);
	} else {
		ksft_print_msg("run %u: seed %u\n", index, seed);
	}

	ret = run(model_case, m);
	model_print_trace(m, seed);
	if (boot)
		boot_print_trace(m, ret != 0);
	ksft_test_result(!ret, "runfd %srun %u\n", boot ? "parallel " : "", index);
}

static unsigned int parse_uint(const char *arg, const char *name, int base,
			       unsigned int max)
{
	unsigned long n;
	char *end;

	errno = 0;
	n = strtoul(arg, &end, base);
	if (arg[0] < '0' || arg[0] > '9' || errno || *end || n > max)
		ksft_exit_fail_msg("invalid %s (expected 0..%u): %s\n", name, max, arg);
	return n;
}

int main(int argc, char **argv)
{
	static const struct option options[] = {
		{ "threads", required_argument, NULL, 't' },
		{ "start-window-ms", required_argument, NULL, 'w' },
		{},
	};
	struct boot_config boot = { .threads = 4, .window_ms = 10 };
	unsigned int seeds[32] = { 0, 1, 2, 3 };
	struct model *model;
	unsigned int count;
	unsigned int i;
	int opt, fd;

	ksft_print_header();
	while ((opt = getopt_long(argc, argv, "", options, NULL)) != -1) {
		switch (opt) {
		case 't':
			boot.threads = parse_uint(optarg, "threads", 10, MAX_BOOT_THREADS);
			break;
		case 'w':
			boot.window_ms = parse_uint(optarg, "start window", 10,
						    MAX_START_WINDOW_MS);
			break;
		default:
			ksft_exit_fail_msg("usage: %s %s\n", argv[0],
					   "[--threads N] [--start-window-ms MS] [seed]");
		}
	}
	if (argc - optind > 1)
		ksft_exit_fail_msg("expected at most one seed\n");
	if (optind < argc) {
		seeds[0] = parse_uint(argv[optind], "seed", 0, UINT_MAX);
		count = 1;
	} else {
		ssize_t bytes = sizeof(seeds) - NR_PATHS * sizeof(*seeds);

		if (getrandom(&seeds[NR_PATHS], bytes, 0) != bytes)
			ksft_exit_fail_msg("could not read random seeds\n");
		count = ARRAY_SIZE(seeds);
	}
	fd = syscall(__NR_runfd, 0);
	if (fd < 0 && errno == ENOSYS)
		ksft_exit_skip("runfd is not available\n");
	if (fd >= 0)
		close(fd);
	if (prctl(PR_SET_CHILD_SUBREAPER, 1) < 0)
		ksft_exit_fail_perror("PR_SET_CHILD_SUBREAPER");
	model = mmap(NULL, sizeof(*model), PROT_READ | PROT_WRITE,
		     MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (model == MAP_FAILED)
		ksft_exit_fail_perror("mmap model");
	ksft_set_plan(count * (boot.threads ? 2 : 1) + 3);

	for (i = 0; i < count; i++) {
		model_run_seed(model, seeds[i], NULL, i);
		if (boot.threads)
			model_run_seed(model, seeds[i], &boot, i);
	}

	ksft_test_result(!run(run_check_autokill, NULL),
			 "RUNFD_AUTOKILL final close\n");
	for (i = 0; i < 2; i++) {
		bool transfer = i;

		ksft_test_result(!run(run_check_controller_death, &transfer),
				 "RUNFD_AUTOKILL controller death (%s)\n",
				 transfer ? "transferred runfd" : "last runfd");
	}
	ksft_finished();
}
#endif
