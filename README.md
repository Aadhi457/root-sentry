# Root-Sentry: Kernel-Level Rootkit Detector with Tiered Response Engine

A high-performance Linux Kernel Module (LKM) and userspace defense daemon that performs multi-vector cross-view rootkit detection paired with an automated tiered response engine.

---

## 📌 Project Status: 50% Milestone Complete

| Phase | Milestone Description | Status | Scope & Capabilities |
|---|---|---|---|
| **Phase 1** | **Foundations & Baseline** | ✅ **COMPLETE** | Temporary kprobe `kallsyms_lookup_name` resolution; live `sys_call_table` baseline capture; `_stext`..`_etext` bounds. |
| **Phase 2** | **Multi-Vector Detection Engine** | ✅ **COMPLETE** | **Hidden Processes**: RCU `for_each_process` vs VFS inode lookup (`kern_path`).<br>**Hidden Modules**: `module_kset` sysfs comparison vs `modules` linked list.<br>**Hidden Sockets**: Inode socket enumeration in task `fdtable` vs procfs.<br>**Syscall Integrity**: Baseline snapshot delta verification. |
| **Phase 3** | **Tiered Response Engine** | ✅ **COMPLETE** | **Tier 1 (Alert)**: Circular event ring buffer + structured telemetry.<br>**Tier 2 (Quarantine)**: Process freezing via `send_sig(SIGSTOP)` or termination via `SIGKILL`.<br>**Tier 3 (Restore)**: Safe page table write restoration using `set_memory_rw`/`set_memory_ro`.<br>**Confidence Dispatcher**: Autonomous multi-signal threat scoring. |
| **Phase 4** | Self-Protection & Hardening | ⏳ Planned | Module unlinking self-defense, control channel integrity. |
| **Phase 5** | Adversarial Evaluation | ⏳ Planned | Live malware testing against Diamorphine and Reptile rootkits. |
| **Phase 6** | Report & Defense | ⏳ Planned | Benchmark results, false-positive metrics, final presentation. |

---

## 🏗️ Architecture Overview

```
                      +---------------------------------------+
                      |   Userspace Daemon / Console (rkd.py) |
                      |    [Status] [Scan] [Restore] [Alerts] |
                      +-------------------+-------------------+
                                          |
                              ioctl() via /dev/rkdetect
                                          |
+-----------------------------------------v-----------------------------------------+
|                                 rkdetect LKM                                      |
|                                                                                   |
|  [ Phase 1: Foundations ]                                                         |
|    - symbols.c   : Dynamic resolution of unexported symbols via kprobe            |
|    - baseline.c  : Capture clean snapshot of sys_call_table and text limits      |
|                                                                                   |
|  [ Phase 2: Multi-Vector Detection Engine ]                                       |
|    - procdetect.c: Cross-view process walking under RCU vs VFS direct inode check |
|    - moddetect.c : Cross-view diff between module_kset and standard module list   |
|    - netdetect.c : Cross-view process fdtable socket check vs /proc/net/tcp       |
|                                                                                   |
|  [ Phase 3: Tiered Response Engine & Dispatcher ]                                 |
|    - response.c  : Tier 1 Alerting (ring buffer & telemetry)                      |
|                  : Tier 2 Quarantine (SIGSTOP task freeze)                        |
|                  : Tier 3 Restoration (set_memory_rw/ro sys_call_table repair)   |
|                  : Confidence Dispatcher (0-100 scoring engine)                   |
+-----------------------------------------------------------------------------------+
```

---

## 🚀 Building & Verification

### 1. Build Kernel Module
```bash
cd kmod
make
```
Builds `rkdetect.ko` against current kernel headers.

### 2. Run Comprehensive Verification Suite (Working Output)
```bash
python3 tests/test_root_sentry.py
```
Validates:
- Kernel module binary compilation and all required subsystem symbols
- Cross-view process detection algorithm & persistence filter
- Cross-view kernel module detection algorithm
- Tiered Response Engine & Confidence Dispatcher state transitions
- Userspace daemon CLI parameters and structure serialization

### 3. Load Kernel Module & Run Daemon (Requires Root)
```bash
# Load module into running kernel
sudo make -C kmod load

# Verify module loaded and /dev/rkdetect created
ls -l /dev/rkdetect
dmesg | grep rkdetect | tail -10

# Perform an on-demand multi-vector scan
sudo python3 daemon/rkd.py --scan

# View live system status & response telemetry
sudo python3 daemon/rkd.py --status

# Trigger Tier 3 restoration of any hooked syscalls
sudo python3 daemon/rkd.py --restore

# Run daemon continuously in background monitoring mode
sudo python3 daemon/rkd.py --daemon --interval 30 --verbose
```

---

## 🔒 Deliberate Safety & Security Principles

1. **No CR0.WP Toggling**: Modern x86_64 kernels pin the write-protect bit; flipping it can cause unpredictable crashes. Tier 3 restoration uses `set_memory_rw` and `set_memory_ro`.
2. **Persistence Filtering**: Transient processes that spawn/exit between scan views do not trigger alerts; a threat must persist across `RKD_PERSIST_THRESH` (2) scans before confirmation.
3. **No Blanket Text Hashing**: Kernel text is self-patching (alternatives, ftrace, kprobes). Integrity checks specifically target function pointers in `sys_call_table`.
