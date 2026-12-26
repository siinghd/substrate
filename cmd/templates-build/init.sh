#!/bin/sh
# Process 1 of a Substrate microVM: prepare the system, then keep the guest
# agent running. Installed as /sbin/init by templates-build --ext4.
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

mount -o remount,rw /
[ -e /proc/self ] || mount -t proc -o nosuid,nodev,noexec proc /proc
mount -t sysfs -o nosuid,nodev,noexec sysfs /sys
# The kernel may have mounted /dev already.
[ -c /dev/null ] || mount -t devtmpfs -o nosuid devtmpfs /dev
mkdir -p /dev/pts /dev/shm
mount -t devpts -o nosuid,noexec,mode=620,ptmxmode=666 devpts /dev/pts
mount -t tmpfs -o nosuid,nodev,mode=1777 tmpfs /dev/shm
mount -t tmpfs -o nosuid,nodev,mode=755 tmpfs /run
mkdir -p /run/substrate

# Without a network the kernel leaves loopback down.
ip link set lo up 2>/dev/null || ifconfig lo up 2>/dev/null

# shellcheck disable=SC3045  # every shell an image ships has it
ulimit -n 1048576 2>/dev/null || ulimit -n 65536

# A shell waiting for one child also reaps orphans, which is the other duty of
# process 1. It must never exit: the kernel would panic.
while :; do
	/usr/local/sbin/guestd
	echo "init: guestd exited with status $?; restarting" >/dev/console
	sleep 1
done
