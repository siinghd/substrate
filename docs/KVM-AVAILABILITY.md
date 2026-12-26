# Can this host run the `hv` tier?

The `hv` tier needs hardware virtualisation. Most rented virtual machines do not
offer it. Check for it like this:

```sh
test -r /dev/kvm -a -w /dev/kvm && grep -w kvm /proc/misc
```

If that prints nothing, use `driver.name: gvisor`. Do not create `/dev/kvm` by hand:
the device is not what is missing, as the [example](#an-example-of-a-host-that-cannot)
shows. Without it, look for a bare-metal machine, or a virtual one with *nested
virtualisation*.

A host that has it also needs:

- `firecracker` and `jailer` from the same **v1.18** release, under exactly these
  names. The driver refuses any other release line.
- root, with `CAP_SYS_PTRACE`: without it the driver cannot tell whether a VM is
  still running
- `/dev/net/tun`, and cgroup v2 with the `cpu`, `memory` and `pids` controllers
- `node.jail_dir` on a filesystem that is not mounted `nodev` or `noexec`
- a guest kernel with the options in [`TEMPLATES.md`](TEMPLATES.md#hv-tier), among
  them `CONFIG_IP_PNP`

Then run `make kvm-test` there. **It has never passed anywhere, because it has never
been run.** Until it has, `noded` refuses `driver.name: firecracker` unless
`driver.experimental_firecracker: true` acknowledges the risk.

## An example of a host that cannot

The machine this project is developed on. Recorded so nobody repeats the
investigation. `/dev/kvm` **cannot be created there**, not for want of privilege,
but because the kernel's KVM subsystem never initialized.

### Evidence

```
$ uname -m                      aarch64
$ systemd-detect-virt           kvm          # we are ourselves a KVM guest
$ lscpu | grep 'Model name'     Neoverse-N1
$ grep Features /proc/cpuinfo
  fp asimd evtstrm aes pmull sha1 sha2 crc32 atomics fphp asimdhp cpuid
  asimdrdm lrcpc dcpop asimddp ssbs
$ modinfo kvm | head -2
  name: kvm
  filename: (builtin)                        # not a module; nothing to load
$ sudo modprobe kvm; echo $?    0            # no-op, it is builtin
$ grep kvm /proc/misc                        # EMPTY -- misc minor 232 absent
$ sudo mknod /tmp/kvmprobe c 10 232
$ python3 -c "import os; os.open('/tmp/kvmprobe', os.O_RDWR)"
  OSError: [Errno 19] No such device
```

`/proc/misc` is the decisive one: KVM registers misc minor 232 **only if
`kvm_arch_init` succeeded**. It is absent, and opening a hand-made node returns
`ENODEV`. The device node is not the thing that is missing.

### Root cause

arm64 KVM requires the kernel to run at **EL2**. This kernel runs at EL1
because it is a guest. Getting KVM inside a guest needs **nested
virtualization**, which on arm64 requires **ARMv8.4-NV** hardware. Neoverse-N1
is ARMv8.2 and its feature list has no `nv`. Being root changes nothing: this is
a limit of the hardware, not of permissions.

## What was done instead

The test doubles were made faithful. `fakevmm_test.go` and `fakejailer_test.go` in
`internal/vmm/firecracker` follow the documentation and source of Firecracker v1.18.
Among other things they enforce its state machine:

- instance states `Not started` -> `Running` <-> `Paused`
- `InstanceStart` requires a boot source and a root drive, only from `Not started`
- `PATCH /vm` `Paused` requires `Running`; `Resumed` requires `Paused`
- `PUT /snapshot/create` requires the microVM to be paused
- `PUT /snapshot/load` only from `Not started`
- configuration endpoints are rejected after boot

An earlier double answered `204` to everything, and hid four real defects.

## What still needs real hardware

Following a contract is not the same as working. Still unverified:

- that a guest boots, connects, and has a network
- that a restored guest actually resumes, with a new identity and the right time
- the latency of snapshots and restores against the goal of p50 <= 300 ms
  (`bench/phase0`)
- the chroot and user ids under a real jailer
- the vsock connection through a real Firecracker device
- recovery of running VMs after `noded` has restarted
