.. SPDX-License-Identifier: GPL-2.0

===========
runfd uAPI
===========

Overview
========

A multithreaded manager can configure a run's namespaces before starting
PID 1 without changing its own credentials, root directory or namespaces.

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

Install ID mappings on the user namespace descriptor instead of writing a
helper process's ``/proc/<pid>/uid_map`` and ``/proc/<pid>/gid_map``::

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
parameter, even one the filesystem rejects. The caller must use the
credentials saved by fsopen(2); binding does not change them.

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
  run, subject to the usual mount permission checks. With
  ``MOVE_MOUNT_T_MNTNS``, the origin must match either the destination
  or the caller's current mount namespace. The caller must have
  ``CAP_SYS_ADMIN`` in the user namespace owning the destination mount
  namespace.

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
- With it, move_mount(2) recursively clones a path from the caller's mount
  namespace into a different mount namespace. The caller must have
  ``CAP_SYS_ADMIN`` in the user namespace owning the source mount namespace.
  The resolved source must not be a symbolic link. ``MOVE_MOUNT_CLONE``
  requires ``MOVE_MOUNT_T_MNTNS``.

With ``MOVE_MOUNT_T_MNTNS``:

- The caller must have ``CAP_SYS_ADMIN`` in the user namespace of the run.
  A chrooted caller also needs ``CAP_SYS_CHROOT`` in its own user namespace.
- ``MOVE_MOUNT_T_EMPTY_PATH`` and ``MOVE_MOUNT_SET_GROUP`` are rejected with
  ``-EINVAL``.
- A source mount namespace owned by an ancestor or unrelated user namespace
  is treated as foreign. The attached tree's mount flags are locked as in a
  less privileged mount namespace. Individual locked mounts cannot be
  unmounted inside the run. With ``MOVE_MOUNT_CLONE``, clones of shared
  mounts in a foreign source tree become slaves of their source.
- Mounts can be added after init starts.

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

A helper process can create namespaces with clone3(2) or unshare(2), allowing
its launcher to write ID maps through the helper's ``/proc/<pid>`` files.
setns(2) can join existing namespaces where permitted. pidfds can supervise
individual processes, and ``CLONE_INTO_CGROUP`` can place a child in a
cgroup at creation.

For mounting, open_tree(2) with ``OPEN_TREE_CLONE`` can produce a detached
copy to attach with move_mount(2). ``OPEN_TREE_NAMESPACE`` can create a
mount namespace from a tree, and ``FSMOUNT_NAMESPACE`` can create one from
a new filesystem. Neither of the latter two populates an existing mount
namespace. The procfs ``pidns=`` mount parameter can select a PID namespace
without binding the context to a run.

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
