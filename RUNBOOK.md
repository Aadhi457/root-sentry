# Root Sentry (`rkdetect`) — Operational Runbook & Architecture Guide

This guide provides complete instructions on how to build, deploy, run, and test **Root Sentry (`rkdetect`)**, along with a detailed explanation of its internal architecture and detection mechanisms.

---

## 1. System Overview

**Root Sentry** is a defensive Linux kernel module designed to detect and counter stealth kernel-level rootkits (such as *Diamorphine* and *Reptile*). Operating inside kernel space (Ring 0), it actively monitors three core security vectors:

```
┌────────────────────────────────────────────────────────────────────────┐
│                        Root Sentry (rkdetect.ko)                       │
├─────────────────────────┬────────────────────────┬─────────────────────┤
│   Cross-View Scanner    │    Canary Tripwires    │   Syscall Integrity │
│      (process.c)        │       (canary.c)       │     (syscall.c)     │
├─────────────────────────┼────────────────────────┼─────────────────────┤
│ View A: for_each_thread │ Decoy thread monitoring│ Live vs Snapshot    │
│ View B: find_task_by_pid│ Detects list unlinking │ Pointer text bounds │
│ 2-Scan Hysteresis Filter│ Poison pointer checks  │ CRITICAL vs WARNING │
└─────────────────────────┴────────────────────────┴─────────────────────┘
```

---

## 2. Environment & Prerequisites

### Architecture & Isolation Model
* **Development Host**: Arch Linux / Wayland (used for editing code and orchestrating VMs; **never** insert untested modules on host).
* **Target Development VM (`rk-dev`)**:
  * OS: Ubuntu Server 24.04 LTS
  * Kernel: `6.8.0-146-generic` (pinned with `apt-mark hold`)
  * VM User: `ryder` (sudo access configured)
  * Default IP: `192.168.122.105` (via `virbr0`)

### Initial Host Setup (If VM does not start)
If `virsh start rk-dev` fails with `Unable to open /dev/net/tun`:
```bash
sudo modprobe tun
echo tun | sudo tee /etc/modules-load.d/tun.conf
virsh start rk-dev
```

Verify SSH connectivity from the host:
```bash
ssh rk-dev "uname -r; whoami"
# Expected output: 6.8.0-146-generic / ryder
```

---

## 3. How to Build & Run Root Sentry

### Option A: One-Shot Remote Deploy (Recommended)
From the host repository root, use the automated deployment script:
```bash
./rkdetect/deploy/deploy.sh rk-dev
```
**What this script does:**
1. Discovers the active IP of `rk-dev` via `virsh domifaddr`.
2. Syncs the repository tree to `ryder@<VM_IP>:~/rkdetect/` using `rsync`.
3. Runs `make clean && make` inside the VM.
4. Unloads any older version (`sudo rmmod rkdetect`).
5. Loads the fresh kernel module (`sudo insmod rkdetect.ko`).
6. Streams the latest 30 lines of `dmesg`.

---

### Option B: Manual Execution Inside the VM
SSH directly into `rk-dev`:
```bash
ssh rk-dev
cd ~/rkdetect/kmod
```

1. **Compile**:
   ```bash
   make clean
   make
   ```
2. **Load Module**:
   ```bash
   sudo insmod rkdetect.ko
   ```
3. **Inspect Kernel Ring Buffer**:
   ```bash
   sudo dmesg | grep 'rkdetect:'
   ```
   **Expected Clean Startup Output:**
   ```text
   rkdetect: loading (phase 2: baseline + canaries + process & syscall detectors)
   rkdetect: kallsyms_lookup_name resolved at ffffffff82433e30
   rkdetect: baseline captured: table=ffffffff83800320 text=[ffffffff82200000-ffffffff83800000] entries=512
   rkdetect: canary: tripwire object initialized (PID 1722)
   rkdetect: process detector started, scanning every 10 s
   rkdetect: syscall table scanner started, scanning every 10 s
   rkdetect: loaded successfully with active tripwires & detectors
   rkdetect: canary: thread started, PID=1722 comm=rkd_canary
   ```
4. **Unload Module**:
   ```bash
   sudo rmmod rkdetect
   ```

---

## 4. How Root Sentry Works Internally

### 4.1 Kprobe Symbol Bootstrap ([`symbols.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/symbols.c))
* **Challenge**: Starting in Linux 5.7, the kernel stopped exporting `kallsyms_lookup_name` to loadable kernel modules. Neither `sys_call_table` nor `find_task_by_vpid` have `EXPORT_SYMBOL`.
* **Solution**: `rkdetect` registers a one-shot `struct kprobe` targeting `"kallsyms_lookup_name"`. The kernel populates `kprobe.addr` with the exact runtime virtual address.
* `rkdetect` captures this address, unregisters the kprobe immediately without letting it trigger, and exposes `rkd_lookup_name(name)` to resolve arbitrary kernel symbols.

---

### 4.2 System Call Baseline Snapshot ([`baseline.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/baseline.c))
* Resolves `sys_call_table`, `_stext`, and `_etext` at load time.
* Allocates an in-memory snapshot array for 512 system calls (`kmalloc_array`).
* Copies the clean runtime addresses of all system call entries.
* Serves as the trusted reference model for all subsequent syscall integrity evaluations.

---

### 4.3 Cross-View Hidden Process Detection ([`process.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/process.c))
Rootkits like *Diamorphine* hide processes by unlinking their `task_struct` from the standard process list (`list_del_rcu(&task->tasks)`). This makes them invisible to `ps`, `top`, and `/proc`. However, the process must remain indexed in the kernel's PID table to receive scheduler time and signals.

Root Sentry performs an active **Cross-View Diff**:

```mermaid
flowchart TD
    subgraph ViewA ["View A: Process Hierarchy"]
        PWalk["for_each_process(task)"]
        TWalk["for_each_thread(task, t)"]
        PWalk --> TWalk
        TWalk --> BitA["tasklist_bitmap (RCU Protected)"]
    end

    subgraph ViewB ["View B: Direct PID Index"]
        PProbe["Loop PID: 1 .. 32768"]
        Lookup["find_task_by_vpid(pid)"]
        PProbe --> Lookup
        Lookup --> BitB["cur_hidden (Found in B, Missing in A)"]
    end

    BitA --> Diff{"Present in B, Missing in A?"}
    BitB --> Diff

    subgraph Filter ["Hysteresis Persistence Filter"]
        Diff -->|Candidate| HCheck{"Observed in Previous Scan?"}
        HCheck -->|Yes| Alert["CONFIRMED Hidden Process (pr_warn)"]
        HCheck -->|No| Cache["Save to rkd_prev_hidden (Wait 1 Cycle)"]
    end
```

* **Worker Thread Walk**: Traverses all threads using `for_each_thread()` inside `for_each_process()` to eliminate false positives from multi-threaded daemons (e.g. `rsyslog`, `multipathd`).
* **Hysteresis Filter**: Short-lived child processes (e.g. shell spawns) can briefly appear in View B before View A is updated. A process is only confirmed as hidden if it appears anomalous across **two consecutive scans** (10 seconds apart).

---

### 4.4 Canary Tripwire Subsystem ([`canary.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/canary.c))
* Spawns an internal decoy thread (`"rkd_canary"`).
* On every scan cycle, `process.c` runs `rkd_canary_check()`:
  1. **Tasklist Presence**: Verifies the canary PID is present in `tasklist_bitmap`. If missing $\rightarrow$ an attacker unlinked the tasklist!
  2. **Pointer Integrity**: Verifies `tasks.next` and `tasks.prev` are non-null and not poisoned (`LIST_POISON1`/`LIST_POISON2`).
  3. **Identity Verification**: Verifies `current->comm` matches `"rkd_canary"`.
* Provides immediate notification if a rootkit engages in blanket unlinking or list corruption.

---

### 4.5 Active Syscall Table Integrity Scanner ([`syscall.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/syscall.c))
* Runs a periodic background scan over all 512 system call entries.
* Compares live pointer `live_addr` against `rkd_bl.syscall_snapshot[nr]`.
* **Dual-Tier Anomaly Categorization**:
  * **CRITICAL**: `live_addr < _stext || live_addr >= _etext`. The entry points **outside core kernel text** (e.g. into `vmalloc` module space where rootkit code resides).
  * **WARNING**: The entry changed, but still points inside kernel text (e.g. dynamic tracepoint or ftrace redirection).

---

### 4.6 Weighted Confidence Scorer & Response Engine ([`response.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/response.c))
When a detector identifies an anomaly, Root Sentry calculates a weighted confidence score (0–100%) and dispatches a defense action according to the active policy:

* **Weighted Scoring Rubric**:
  * Unconfirmed Single-Scan Candidate: `40%` (monitoring only; below default active threshold of 70%)
  * Confirmed Hidden Process: `85%` (triggers active process defense)
  * Canary Tripwire Tripped: `95%` (immediate critical tripwire alarm)
  * Syscall Internal Redirection: `60%` (logged with warning)
  * Syscall Out-of-Bounds Hijack: `99%` (critical security finding, auto-restore if enabled)

* **Tiered Action Matrix**:
  * **Tier 0 (Alert)**: Audit finding to kernel buffer and userspace.
  * **Tier 1 (Throttle)**: Demote process scheduling priority to lowest CPU tier (`set_user_nice(task, 19)`).
  * **Tier 2 (Freeze - Default)**: Dispatches `SIGSTOP` to suspend execution without terminating (reversible; ideal for memory capture & forensics).
  * **Tier 3 (Terminate)**: Dispatches uncatchable `SIGKILL` to neutralize the process immediately.

Module parameters allow runtime policy tuning via sysfs:
* `/sys/module/rkdetect/parameters/process_policy`: `0` (Alert), `1` (Throttle), `2` (Freeze), `3` (Terminate).
* `/sys/module/rkdetect/parameters/min_confidence`: Minimum confidence threshold (default: `70`).

---

## 5. Automated Verification & Testing

Three automated test suites are included in `rkdetect/tests/` to validate each detector against simulated rootkit attacks.

### Test 1: True-Positive Process Hiding Test
**Command (run from host):**
```bash
./rkdetect/tests/run_tp_test.sh rk-dev
```
* **How it works**: Compiles and inserts [`test_hide.ko`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/test_hide/test_hide.c), which creates a background kthread (`rkd_test_hide`) and unlinks it with `list_del_rcu(&task->tasks)`.
* **Verification**: Waits 22 seconds (2 scan cycles). `rkdetect` spots the discrepancy and logs:
  ```text
  rkdetect: CONFIRMED hidden process: pid=3131 comm=rkd_test_hide
  rkdetect: process scan: 1 confirmed hidden process(es)
  [+] SUCCESS: True Positive Confirmed by rkdetect!
  ```

---

### Test 2: Canary Tripwire Test
**Command (run from host):**
```bash
./rkdetect/tests/run_canary_test.sh rk-dev
```
* **How it works**: Compiles and inserts [`test_canary.ko`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/test_canary/test_canary.c), which finds the running `rkd_canary` thread and unlinks it to simulate rootkit evasion.
* **Verification**: Within 12 seconds, `rkdetect` catches the unlinked tripwire:
  ```text
  rkdetect: CANARY TRIPWIRE: canary PID 1722 is MISSING from tasklist (unlinked)!
  rkdetect: CANARY TRIPWIRE: canary task list pointers corrupted or poisoned!
  [+] SUCCESS: Canary Tripwire Successfully Triggered!
  ```

---

### Test 3: Syscall Hijack Detection Test
**Command (run from host):**
```bash
./rkdetect/tests/run_syscall_test.sh rk-dev
```
* **How it works**: Uses the kernel module test parameter `/sys/module/rkdetect/parameters/test_tamper_nr` to simulate an out-of-tree hijack of syscall 449 (pointing to `0xffffffffc0001000` in module space).
* **Verification**: Within 12 seconds, `rkdetect` catches the boundary violation:
  ```text
  rkdetect: CRITICAL: syscall 449 hijacked! live=ffffffffc0001000 (OUTSIDE kernel text [ffffffff82200000-ffffffff83800000]) original=ffffffff8242c510
  rkdetect: syscall scan: 1 compromised syscall(s) detected!
  [+] SUCCESS: Syscall Hijack Caught by rkdetect Scanner!
  ```

---

### Test 4: Response Engine Tiered Defense Test
**Command (run from host):**
```bash
./rkdetect/tests/run_response_test.sh rk-dev
```
* **How it works**: Sets policy to Tier 2 (Freeze via `SIGSTOP`), inserts `test_hide.ko`, and observes automated response dispatch.
* **Verification**: Verifies confidence score calculation (85%) and immediate freeze:
  ```text
  rkdetect: CONFIRMED hidden process: pid=2768 comm=rkd_test_hide
  rkdetect: THREAT DETECTED: pid=2768 comm=rkd_test_hide [Confidence: 85%]
  rkdetect: RESPONSE [FREEZE]: Dispatched SIGSTOP to freeze pid=2768 comm=rkd_test_hide (reversible)
  [+] SUCCESS: Response Engine Confirmed Threat & Dispatched Freeze!
  ```

---

## 6. Project File Layout

```text
root-sentry/
├── CODEBASE_ANALYSIS.md          # Architectural breakdown & Graphify model
├── RUNBOOK.md                    # This operational guide
├── README.md                     # Repository overview
├── graphify-out/                 # Knowledge graph exports (HTML, JSON, report)
│   ├── graph.html                # Interactive 2D/3D browser visualizer
│   └── GRAPH_REPORT.md           # Graph metrics & community analysis
└── rkdetect/
    ├── deploy/
    │   └── deploy.sh             # VM sync, build, reload, and dmesg tail script
    ├── docs/
    │   └── NOTES.md              # Project notes, design rationale & phase map
    ├── kmod/
    │   ├── Makefile              # Kbuild configuration
    │   ├── rkdetect.h            # Central header and data structures
    │   ├── main.c                # Subsystem initialization & teardown coordinator
    │   ├── symbols.c             # Kprobe-based unexported symbol resolution
    │   ├── baseline.c            # Syscall table & text boundary snapshot
    │   ├── canary.c              # Monitored decoy tripwire thread
    │   ├── process.c             # Cross-view differential process scanner
    │   └── syscall.c             # Periodic syscall table integrity scanner
    └── tests/
        ├── run_tp_test.sh        # Test runner for process hiding
        ├── run_canary_test.sh    # Test runner for canary tripwire
        ├── run_syscall_test.sh   # Test runner for syscall hijack
        ├── test_hide/            # Synthetic process-unlinking rootkit module
        ├── test_canary/          # Synthetic canary-unlinking test module
        └── test_hook/            # Synthetic syscall hook test module
```

---

## 7. Known Boundaries & Limitations

1. **Chain of Trust**:
   * The system call baseline is captured at module load time. If a rootkit is already active before `rkdetect` loads, the baseline itself is poisoned.
   * **Mitigation**: Place `rkdetect` in `/etc/modules-load.d/` so it loads as early as possible during the boot sequence on a known-clean system.
2. **Kernel 6.9+ Architecture Boundary**:
   * Linux 6.9 shifted x86_64 system call dispatch away from the raw `sys_call_table` array toward direct C dispatch (`x64_sys_call`). The system call table scanner is designed for Linux kernels **<= 6.8**.
3. **VM Safety**:
   * Always conduct experiments and run synthetic rootkit tests inside `rk-dev` or an isolated test VM (`rk-test`). Never load rootkit test modules directly on the host operating system.
