.. SPDX-License-Identifier: GPL-2.0

===========
runfd uAPI
===========

Overview
========

A multithreaded manager can configure a run's namespaces before starting
PID 1. The manager keeps its own credentials, root directory and namespaces.
The run fd identifies the namespace set and tracks PID 1. Administrative
operations still require the appropriate capabilities in those namespaces.

=========  ============================================  ===========
Namespace  Initial state                                 Replaceable
=========  ============================================  ===========
user       owned by the caller, no ID mappings           no
mount      empty                                         no
PID        new, no processes                             no
UTS        new                                           yes
IPC        new                                           yes
network    new                                           yes
cgroup     new                                           yes
time       new if ``CONFIG_TIME_NS`` is enabled          yes
=========  ============================================  ===========

Replaceable namespaces can be swapped for existing ones with
``RUNFD_SHARE_NSFD`` before the run starts. ``runfd()`` still allocates the
fresh namespaces first, so namespace quotas and creation policy apply even
if the manager intends to replace them.

``RUNFD_SHARE_NSFD`` fails with ``-EBUSY`` while ``FSCONFIG_SET_RUNFD`` is
binding a filesystem context to the run.

Lifecycle
=========

==================  =====================================================
State               Meaning
==================  =====================================================
``RUNFD_NEW``       Being set up. No process has entered the run.
``RUNFD_STARTING``  The first clone3(2) is creating init.
``RUNFD_RUNNING``   Init is running. Other processes can join.
``RUNFD_EXITING``   Init is tearing down the PID namespace.
``RUNFD_DEAD``      Init has exited and the PID namespace has been reaped.
==================  =====================================================

A failed attempt to start init returns the run to ``RUNFD_NEW``.

The results below assume the caller has the required permissions.

============================  =======  ========  =======  =======  ===========
Operation                     NEW      STARTING  RUNNING  EXITING  DEAD
============================  =======  ========  =======  =======  ===========
``RUNFD_SHARE_NSFD``          yes      -EBUSY    -EBUSY   -EBUSY   -EBUSY
``RUNFD_GET_NSFD``, PID       -ESRCH   -ESRCH    yes      -ESRCH   -ESRCH
``RUNFD_GET_NSFD``, others    yes      yes       yes      yes      yes
``clone3(CLONE_INTO_RUNFD)``  starts   waits     joins    -ESRCH   -ESRCH
``pidfd_send_signal()``       -ESRCH   -ESRCH    yes      -ESRCH   -ESRCH
``RUNFD_GET_EXIT_STATUS``     -EAGAIN  -EAGAIN   -EAGAIN  -EAGAIN  exit status
``poll()``                    none     none      none     none     ``POLLHUP``
============================  =======  ========  =======  =======  ===========

Replacing a namespace or losing PID 1 leaves existing namespace fds valid.
For example, after ``RUNFD_SHARE_NSFD``, an fd for the original namespace
still refers to that namespace. The usual access checks for nsfs,
``/proc/<pid>/ns`` and setns(2) apply. ``NS_SET_IDMAP``, ``move_mount()`` and
``FSCONFIG_SET_RUNFD`` check the namespace, mount or filesystem context
independently of the run state.

Setting up a run
================

1. Create the run with runfd(2).
2. Optionally, replace namespaces with ``RUNFD_SHARE_NSFD``.
3. Install ID mappings with ``NS_SET_IDMAP``.
4. Create filesystems with ``FSCONFIG_SET_RUNFD`` and fsmount(2).
5. Install the root mount and other mounts with ``MOVE_MOUNT_T_MNTNS``.
6. Start init with ``clone3(CLONE_INTO_RUNFD)``.

ID mappings
-----------

Use ``NS_SET_IDMAP`` on the user namespace descriptor to install UID and
GID mappings before starting PID 1::

    run_fd = runfd(RUNFD_AUTOKILL);
    userns_fd = ioctl(run_fd, RUNFD_GET_NSFD, CLONE_NEWUSER);

    struct userns_idmap_extent ext = {
            .first = 0,
            .lower_first = 1000,
            .count = 1,
    };
    struct userns_idmap map = {
            .nr_uid_extents = 1,
            .nr_gid_extents = 1,
            .uid_extents = (__u64)(uintptr_t)&ext,
            .gid_extents = (__u64)(uintptr_t)&ext,
    };

    ioctl(userns_fd, NS_SET_IDMAP, &map);

- If any requested UID, GID or project ID map fails validation, neither the
  mappings nor the setgroups policy changes. Each map can be installed only
  once; omitted maps are left unchanged. Successful maps are published
  separately, so a concurrent reader may see one map before another.
- Installing a GID mapping denies setgroups(2) unless the request includes
  ``USERNS_SETGROUPS_ALLOWED`` and setgroups(2) has not already been denied.
- Both the caller and the namespace descriptor opener must be in the target
  user namespace or its parent, hold ``CAP_SYS_ADMIN`` in the target, and
  be authorized to map the requested parent IDs.

A privileged mapping helper can take a namespace descriptor from a manager,
but to install IDs the manager cannot map, the helper must open its own
reference to the namespace, for example by reopening the received descriptor
through ``/proc/self/fd``.

Filesystems
-----------

Bind the filesystem context to the run before creating the superblock::

    fs_fd = fsopen("tmpfs", FSOPEN_CLOEXEC);
    fsconfig(fs_fd, FSCONFIG_SET_RUNFD, NULL, NULL, run_fd);
    fsconfig(fs_fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0);
    root_fd = fsmount(fs_fd, FSMOUNT_CLOEXEC, 0);

A bound context starts with the run's user and network namespaces.

==========  ==========================================================
Filesystem  Notes
==========  ==========================================================
tmpfs       Defaults to the run's mapped root IDs unless overridden.
ramfs       Uses the run's root IDs if mapped.
devpts      Cannot use host-reserved ptys. ``ptmx`` is owned by root of
            the run, if mapped. ``uid=`` and ``gid=`` must be mapped in
            the run.
proc        Uses the run's PID namespace, which must be a descendant of
            the caller's PID namespace. ``pidns=`` is rejected.
mqueue      Uses the run's IPC namespace.
==========  ==========================================================

Binding requires ``CAP_SYS_ADMIN`` in the user namespace owning the run's
mount namespace. It also requires ``CAP_SYS_ADMIN`` in the owner of the run's
network namespace if that namespace differs from the caller's. For proc and
mqueue, the owner of the PID or IPC namespace becomes the context's user
namespace, and the caller must have ``CAP_SYS_ADMIN`` there too. Access to
foreign namespaces is subject to the namespace use policy.

A caller with ``CAP_SYS_ADMIN`` in its own mount namespace can also bind
filesystems that support being mounted into a user namespace from outside
it, such as nfs.

Pass ``NULL`` for both key and value, and the run fd as the last argument.
Bind the context once, before it leaves the creation phase or parses any
parameter, even one the filesystem rejects. The caller's credentials must
match those saved by fsopen(2). Binding preserves the saved credentials.

===============  ==========================================================
Error            Cause
===============  ==========================================================
``-EBADF``       Either nonnegative fd is not open.
``-EBUSY``       The context is no longer in a phase that allows binding.
``-EINVAL``      Invalid arguments or descriptor types, or a proc PID
                 namespace outside the caller's PID namespace subtree.
``-EPERM``       Credentials differ from those saved by fsopen(2), no
                 ``CAP_SYS_ADMIN`` in a required user namespace, or a
                 namespace use policy denied access.
``-EOPNOTSUPP``  The kernel or filesystem does not support binding to a run,
                 or the filesystem cannot be rebound to the run.
===============  ==========================================================

If validation fails before the kernel resets the context, the context is
unchanged. If filesystem initialization or namespace selection fails after
that reset, discard the context and start again with fsopen(2).

A caller without ``CAP_SYS_ADMIN`` in its own mount namespace is restricted:

- fsopen(2) succeeds only for filesystems in the table above and does not
  load filesystem modules.
- The context rejects every command other than ``FSCONFIG_SET_RUNFD`` with
  ``-EPERM`` until the context is bound.

For fsmount(2) on a run-bound context:

- The caller must have ``CAP_SYS_ADMIN`` in the user namespace of the
  context.
- ``FSMOUNT_NAMESPACE`` is not supported. With that flag, a caller lacking
  ``CAP_SYS_ADMIN`` in its own user namespace gets ``-EPERM``. Otherwise a
  valid run-bound context is rejected with ``-EINVAL``.
- The detached mount is owned by the user namespace of the context and
  records the run's mount namespace as its origin. Ordinary move_mount(2)
  can attach it in the caller's current mount namespace, even outside the
  run, subject to the usual mount permission checks.

Mounts
------

Pass the mount namespace descriptor as ``to_dfd`` with
``MOVE_MOUNT_T_MNTNS``::

    mntns_fd = ioctl(run_fd, RUNFD_GET_NSFD, CLONE_NEWNS);

    move_mount(root_fd, "", mntns_fd, "/",
               MOVE_MOUNT_F_EMPTY_PATH | MOVE_MOUNT_T_MNTNS);
    move_mount(AT_FDCWD, "/usr", mntns_fd, "usr",
               MOVE_MOUNT_T_MNTNS | MOVE_MOUNT_CLONE);

``to_pathname`` selects where the mount is attached:

=================  =========================================================
``to_pathname``    Effect
=================  =========================================================
``"/"``            Installs the root mount of the run. Fails with ``-EBUSY``
                   while a mount covers the internal root, and with
                   ``-EINVAL`` together with ``MOVE_MOUNT_BENEATH``.
relative path      Resolved beneath the root mount of the run. Fails with
                   ``-ENOENT`` until the root mount is installed.
absolute path      Fails with ``-EINVAL``.
=================  =========================================================

``MOVE_MOUNT_CLONE`` selects the source:

- Without it, the source must be a detached mount tree, such as one returned
  by fsmount(2) or by open_tree(2) with ``OPEN_TREE_CLONE``.
  If the tree has a recorded origin, it must be the destination or the
  caller's current mount namespace. Unless the origin is the destination,
  the caller needs ``CAP_SYS_ADMIN`` in the user namespace owning its
  current mount namespace. A rootless manager can therefore attach a
  filesystem prepared for the run without mount privileges on the host.
- With it, move_mount(2) recursively clones a path from the caller's mount
  namespace into a different mount namespace. The caller must have
  ``CAP_SYS_ADMIN`` in the user namespace owning the source mount namespace.
  The resolved source must not be a symbolic link. ``MOVE_MOUNT_CLONE``
  requires ``MOVE_MOUNT_T_MNTNS``.

With ``MOVE_MOUNT_T_MNTNS``:

- The caller needs ``CAP_SYS_ADMIN`` in the user namespace that owns the
  destination mount namespace, even when it holds the namespace fd. A
  chrooted caller also needs ``CAP_SYS_CHROOT`` in its own user namespace.
- ``MOVE_MOUNT_T_EMPTY_PATH`` and ``MOVE_MOUNT_SET_GROUP`` are rejected with
  ``-EINVAL``.
- To keep the attachment in the selected namespace, move_mount(2) returns
  ``-EINVAL`` for both detached trees and recursive clones when the
  destination parent is shared.
- A tree from an ancestor or unrelated user namespace is a foreign import.
  A detached foreign tree containing a shared mount is rejected with
  ``-EINVAL``. ``MOVE_MOUNT_CLONE`` makes each shared mount's copy a slave
  of the source peer group.
- The kernel locks restrictive mount flags and non-expiring submounts of
  foreign imports as it does when copying into a less privileged mount
  namespace. A mount administrator in the destination can detach the
  imported tree as a unit with ``umount2(MNT_DETACH)``, exposing the
  underlying path. The usual unmount permission checks apply to the manager.
- Mounts can be added after init starts. They survive closure of the run fd.
  Mount namespace teardown releases any remaining mounts.

Starting and supervising a run
==============================

The child inherits copy-on-write memory and a copy of the caller's file
descriptor table. Close-on-exec descriptors stay open until execve(2)
succeeds. Run only trusted code before execve(2), and close or mark
close-on-exec any descriptors the payload must not inherit.

With procfs mounted on the host, build against this kernel's exported headers
and run the example::

    make headers_install INSTALL_HDR_PATH=/tmp/runfd-uapi
    cc -static -Wall -Wextra -I/tmp/runfd-uapi/include \
        Documentation/userspace-api/runfd-example.c -o /tmp/runfd-example
    /tmp/runfd-example

.. literalinclude:: runfd-example.c
   :language: c

Use poll(2) to wait for ``POLLHUP``, then ``RUNFD_GET_EXIT_STATUS`` to read
init's exit status. To reap init, its parent must still wait for the child
separately. For any later children started from outside the run, their
parents must reap them without waiting for poll hangup first: PID namespace
teardown waits for them to be reaped. Use ``CLONE_AUTOREAP`` for those
children if their individual exit status is not needed.

A blocking poll(2) keeps the run file alive. Do not rely on closing the
same file descriptor from a different thread to interrupt a poll or trigger
``RUNFD_AUTOKILL`` while the poll is pending. To stop the run and still
observe its exit status, signal it while retaining the run fd.

Existing interfaces
===================

The runfd selftest compares two ways to start PID 1 with mapped IDs, a
tmpfs root and procfs. Both leave the multithreaded manager in its original
namespaces. The difference is which task performs setup:

- A helper can use clone3(2) or unshare(2) to create namespaces. The manager
  writes ``/proc/<pid>/uid_map`` and ``/proc/<pid>/gid_map`` while the
  helper waits. With runfd, the manager installs the maps with
  ``NS_SET_IDMAP`` before starting PID 1.
- ``CLONE_EMPTY_MNTNS`` gives a task an empty mount namespace. A manager can
  also create a namespace from a tree with ``OPEN_TREE_NAMESPACE`` or from
  a filesystem with ``FSMOUNT_NAMESPACE``. ``MOVE_MOUNT_T_MNTNS`` attaches
  a mount to an existing namespace by fd. ``MOVE_MOUNT_CLONE`` combines a
  recursive copy and attachment in one call.
- The procfs ``pidns=`` parameter selects a PID namespace by fd.
  ``RUNFD_GET_NSFD`` returns a PID namespace fd only while init is running.
  Before launch, ``FSCONFIG_SET_RUNFD`` selects the run's PID namespace
  directly.
- setns(2) with a pidfd or namespace fds changes the calling thread's
  namespaces. ``CLONE_INTO_RUNFD`` selects the child's namespaces.
- ``CLONE_INTO_CGROUP`` places the child in a cgroup. ``cgroup.kill`` sends
  ``SIGKILL`` to all processes in a cgroup and its descendants. Given a run
  fd, pidfd_send_signal(2) attempts delivery once per member thread group.
- ``PIDFD_INFO_EXIT`` reports an individual process's exit status. The
  manager obtains the run fd before starting init and can read init's exit
  status from it after PID namespace teardown. The parent reaps init with
  waitpid(2).

API reference
=============

runfd()
-------

.. kernel-doc:: kernel/runfd.c
   :identifiers: sys_runfd

.. kernel-doc:: include/uapi/linux/runfd.h
   :identifiers: runfd_flags

RUNFD_GET_NSFD
--------------

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_GET_NSFD

RUNFD_SHARE_NSFD
----------------

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_SHARE_NSFD

CLONE_INTO_RUNFD
----------------

.. kernel-doc:: kernel/runfd.c
   :doc: CLONE_INTO_RUNFD

RUNFD_GET_EXIT_STATUS
---------------------

.. kernel-doc:: include/uapi/linux/runfd.h
   :doc: RUNFD_GET_EXIT_STATUS

pidfd_send_signal()
-------------------

.. kernel-doc:: kernel/runfd.c
   :doc: pidfd_send_signal
