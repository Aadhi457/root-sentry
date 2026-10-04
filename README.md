# rkdetect — Kernel-Level Rootkit Detector with Tiered Response Engine

A Linux Kernel Module (LKM) that performs cross-view detection of hidden
processes, hooked syscall-table entries, and (in later phases) hidden network
connections — paired with a tiered, fail-safe response engine.

## Project layout

```
root-sentry/
├── kmod/                  Kernel module source
│   ├── Makefile
│   ├── rkdetect.h         Shared structs, prototypes, ioctl definitions
│   ├── symbols.c          kprobe-based kallsyms_lookup_name resolution
│   ├── baseline.c         sys_call_table snapshot + _stext/_etext bounds
│   ├── procdetect.c       Hidden-process detector (Phase 2)
│   ├── chardev.c          /dev/rkdetect character device + ioctl dispatch
│   └── main.c             Module init/exit, wires subsystems together
├── daemon/
│   └── rkd.py             Python userspace daemon (ioctl client)
├── deploy/
│   └── deploy.sh          rsync + remote build/reload helper
├── docs/
│   └── REPORT.md          Full project handoff report
└── ins.md                 Project instructions / continuation notes
```

## Phase status

| Phase | Description                              | Status      |
|-------|------------------------------------------|-------------|
| 1     | Symbol resolution + baseline capture     | ✅ Complete |
| 2     | Hidden-process detector + chardev        | ✅ Complete |
| 3     | Response engine (alert/quarantine/restore)| 🔲 Planned  |
| 4     | Self-protection & hardening              | 🔲 Planned  |
| 5     | Evaluation (Diamorphine, Reptile)        | 🔲 Planned  |
| 6     | Report & defence                         | 🔲 Planned  |

## Quick start

### Build

```bash
cd kmod
make          # builds rkdetect.ko
```

### Load & verify

```bash
make load                        # sudo insmod rkdetect.ko
make log                         # sudo dmesg | grep rkdetect | tail -30
ls -l /dev/rkdetect              # should appear after insmod
```

### Run daemon (one-shot scan)

```bash
sudo python3 daemon/rkd.py --once
```

### Run daemon (continuous, 60 s interval)

```bash
sudo python3 daemon/rkd.py --interval 60 --log /var/log/rkdetect.log
```

### Check syscall-table integrity

```bash
sudo python3 daemon/rkd.py --check-sct
```

### Unload

```bash
make unload
```

## IOCTL interface

| IOCTL              | Direction | Description                              |
|--------------------|-----------|------------------------------------------|
| `RKD_IOC_SCAN`     | none      | Trigger immediate process scan           |
| `RKD_IOC_GET_PROCS`| read      | Drain hidden-process findings to user    |
| `RKD_IOC_CHECK_SCT`| read      | Count hooked syscall-table entries       |

## Design decisions (do not change without discussion)

- `.text` is **not** hashed — the kernel patches itself at runtime (ftrace,
  alternatives, jump labels), so hashing would produce constant false positives.
- A hidden-process finding requires **2 consecutive scans** before reporting,
  to avoid flagging short-lived kernel threads.
- Tier 3 (syscall restoration) will use `set_memory_rw`/`set_memory_ro`, **not**
  CR0.WP toggling — modern kernels pin CR0.WP.
- Tier 2 (quarantine) will use **cgroup v2 freezer + nftables**, not seccomp
  (seccomp cannot be applied to another process from outside).
