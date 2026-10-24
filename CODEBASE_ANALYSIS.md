# Root Sentry (`rkdetect`) — Codebase Architecture & File Analysis

This document provides a comprehensive structural and functional analysis of the **Root Sentry (`rkdetect`)** repository, detailing what every file does, how components interact, and visual architecture/dependency graphs derived from the Graphify knowledge model.

---

## 1. System Overview

**Root Sentry** (implemented as the Linux kernel module `rkdetect`) is an active kernel-level rootkit detection and defense framework. It is designed to run in privileged kernel space to identify stealth rootkits (such as *Diamorphine*) by detecting state discrepancies, hook installations, and unlinked structures.

### Key Capabilities
1. **Dynamic Kernel Symbol Bootstrap via Kprobe (`symbols.c`)**: Overcomes the unexporting of `kallsyms_lookup_name` (since Linux 5.7) using a one-shot kprobe hook.
2. **System Call Table Baseline Capture (`baseline.c`)**: Snapshots the system call table (`sys_call_table`) and bounds (`_stext` to `_etext`) at load time to detect pointer tampering and unauthorized syscall overrides.
3. **Cross-View Diff Hidden Process Detection (`process.c`)**: Detects rootkits that unlink processes from the OS task list by comparing process-table traversal against direct PID lookup trees (`find_task_by_vpid`) with a 2-cycle hysteresis filter to eliminate transient false positives.
4. **Isolated Virtualized Remote Deployment (`deploy.sh`)**: Syncs source code and builds inside a dedicated test VM (`rk-dev` / `rk-test`) rather than testing directly on the development host.

---

## 2. Comprehensive File-by-File Analysis

| Path | Type | Role & Description |
| :--- | :--- | :--- |
| [`rkdetect/kmod/rkdetect.h`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/rkdetect.h) | C Header | Central module header declaring public interfaces, data structures, constants (`RKD_MAX_SYSCALLS`), and function prototypes across sub-modules. |
| [`rkdetect/kmod/main.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/main.c) | C Source | Kernel module entry (`module_init`) and exit (`module_exit`) routines orchestrating subsystem lifecycle. |
| [`rkdetect/kmod/symbols.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/symbols.c) | C Source | Resolves unexported kernel symbols by temporarily registering a kprobe on `kallsyms_lookup_name`. |
| [`rkdetect/kmod/baseline.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/baseline.c) | C Source | Captures and stores an in-memory snapshot of the system call dispatch table and text bounds during early initialization. |
| [`rkdetect/kmod/canary.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/canary.c) | C Source | Spawns and monitors a decoy kernel thread (`rkd_canary`) as a tripwire against blanket tasklist unlinking and poisoning. |
| [`rkdetect/kmod/process.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/process.c) | C Source | Implements Phase 2 cross-view differential scanning on a self-rearming kernel workqueue (`delayed_work`). |
| [`rkdetect/kmod/syscall.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/syscall.c) | C Source | Active system call table integrity scanner checking against load-time baseline and core kernel text bounds. |
| [`rkdetect/kmod/response.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/response.c) | C Source | Phase 3 weighted confidence scorer and tiered response engine (Alert, Throttle via nice +19, Freeze via SIGSTOP, Terminate via SIGKILL). |
| [`rkdetect/kmod/Makefile`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/Makefile) | Kbuild / Make | Out-of-tree kernel module build configuration linking all component objects into `rkdetect.ko`. |
| [`rkdetect/deploy/deploy.sh`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/deploy/deploy.sh) | Bash Script | Host automation script using `virsh`, `rsync`, and SSH to sync, compile, reload `rkdetect.ko`, and stream `dmesg` logs inside a KVM/QEMU guest. |
| [`rkdetect/tests/test_hide/test_hide.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/test_hide/test_hide.c) | C Source | Synthetic rootkit test module mimicking Diamorphine's tasklist unlinking for true-positive validation. |
| [`rkdetect/tests/test_canary/test_canary.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/test_canary/test_canary.c) | C Source | Synthetic tripwire test unlinking `rkd_canary` to verify immediate tampering detection. |
| [`rkdetect/tests/run_tp_test.sh`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/run_tp_test.sh) | Bash Script | Automated test runner verifying true-positive hidden process detection and 2-scan hysteresis. |
| [`rkdetect/tests/run_canary_test.sh`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/run_canary_test.sh) | Bash Script | Automated test runner verifying canary tripwire alerts upon list unlinking. |
| [`rkdetect/tests/run_syscall_test.sh`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/run_syscall_test.sh) | Bash Script | Automated test runner verifying detection of hijacked syscall entries outside kernel text. |
| [`rkdetect/tests/run_response_test.sh`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/tests/run_response_test.sh) | Bash Script | Automated test runner verifying confidence scoring and tiered defensive actions (Freeze/Throttle/Alert). |
| [`rkdetect/docs/NOTES.md`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/docs/NOTES.md) | Markdown | Architecture design notes, environmental constraints, threat models, limitations, and phase roadmap. |
| [`README.md`](file:///home/cj/Projects/root-sentry/root-sentry/README.md) | Markdown | Root repository documentation stub. |

---

### Detailed File Breakdown

### [`rkdetect/kmod/rkdetect.h`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/rkdetect.h)
- **Role**: Core internal API definitions.
- **Key Structs**:
  - `struct rkd_baseline`: Holds pointers to the resolved `sys_call_table`, captured `syscall_snapshot` array, `syscall_count`, and text boundaries (`text_start`, `text_end`).
- **Exported Symbols**:
  - `rkd_symbols_init()`, `rkd_symbols_exit()`, `rkd_lookup_name()`
  - `rkd_baseline_capture()`, `rkd_baseline_free()`, `rkd_baseline_check_entry()`
  - `rkd_process_init()`, `rkd_process_exit()`

---

### [`rkdetect/kmod/main.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/main.c)
- **Role**: Kernel module entry point and error-handling coordinator.
- **Key Functions**:
  - `rkdetect_init()`:
    1. Calls `rkd_symbols_init()` to bootstrap symbol lookup.
    2. Calls `rkd_baseline_capture()` to snapshot the syscall table.
    3. Calls `rkd_process_init()` to launch the periodic background process scanner.
    4. Handles cascading teardown on partial initialization failure.
  - `rkdetect_exit()`:
    1. Stops the process scanner workqueue via `rkd_process_exit()`.
    2. Releases baseline buffers via `rkd_baseline_free()`.
    3. Cleans up symbol pointers via `rkd_symbols_exit()`.

---

### [`rkdetect/kmod/symbols.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/symbols.c)
- **Role**: Kernel symbol resolution bootstrap.
- **Technical Mechanism**:
  - In modern Linux kernels (>= 5.7), `kallsyms_lookup_name` is no longer exported to modules.
  - Registers a temporary `struct kprobe` targeting symbol `"kallsyms_lookup_name"`.
  - The kernel populates `kprobe.addr` with the exact virtual address of `kallsyms_lookup_name`.
  - Immediately unregisters the kprobe without executing probe handlers.
  - Caches the function pointer `rkd_kln` and provides `rkd_lookup_name(const char *name)` to resolve arbitrary kernel functions and variables (e.g. `sys_call_table`, `find_task_by_vpid`, `_stext`, `_etext`).

---

### [`rkdetect/kmod/baseline.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/baseline.c)
- **Role**: Early baseline capture of syscall tables and kernel text boundaries.
- **Key Functions & Logic**:
  - `rkd_baseline_capture()`: Uses `rkd_lookup_name` to find `sys_call_table`, `_stext`, and `_etext`. Allocates a snapshot buffer with `kmalloc_array` for 450 syscall slots and records live handler addresses.
  - `rkd_baseline_free()`: Frees the snapshot buffer with `kfree`.
  - `rkd_baseline_check_entry(nr, *live_addr)`: Compares a live syscall table entry against the load-time snapshot; returns true if modified.
- **Important Design Rationale**:
  - Relies on early loading (`modules-load.d`) before rootkits are active ("Chain of Trust").
  - Avoids section-wide hashing of `.text` because kernel live-patching (alternatives, jump labels, ftrace) causes frequent false positives.

---

### [`rkdetect/kmod/process.c`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/kmod/process.c)
- **Role**: Cross-view differential scanner for hidden processes (Phase 2).
- **Technique**:
  - **View A (Process Graph)**: Uses `for_each_process(task)` with nested `for_each_thread(task, t)` protected by `rcu_read_lock()` to mark all thread PIDs in a bitmap (`tasklist_bitmap`).
  - **View B (PID Tree)**: Direct indexed lookup for all valid PIDs (1 to 32768) using `find_task_by_vpid(pid)`.
  - **Hysteresis / Stability Filter**: Hidden candidates are compared against `rkd_prev_hidden`. Findings are only confirmed and logged (`pr_warn`) if detected across **two consecutive scans** to avoid transient false alarms from short-lived child processes.
  - **Execution**: Uses self-rearming `delayed_work` (`rkd_scan_once`) on the system workqueue with a configurable scan interval (`scan_interval_sec` default: 10s).

---

### [`rkdetect/deploy/deploy.sh`](file:///home/cj/Projects/root-sentry/root-sentry/rkdetect/deploy/deploy.sh)
- **Role**: Host development orchestration.
- **Workflow**:
  1. Inspects active IP of the target KVM domain (`rk-dev`) using `virsh domifaddr`.
  2. Synchronizes repository tree using `rsync` (excluding `.git`, binaries, object files).
  3. Executes remote compilation via SSH (`make clean && make`).
  4. Unloads any existing `rkdetect` module and loads the fresh `rkdetect.ko`.
  5. Captures and prints the latest 30 lines of `dmesg`.

---

## 3. Architecture & Dependency Graphs

### 3.1 Component Architecture & Control Flow

```mermaid
flowchart TD
    subgraph Host ["Development Host (Arch Linux)"]
        DeployScript["rkdetect/deploy/deploy.sh"]
    end

    subgraph GuestVM ["Target VM (Ubuntu 24.04 / Kernel 6.8)"]
        subgraph Lifecycle ["Module Entry / Exit (main.c)"]
            Init["rkdetect_init()"]
            Exit["rkdetect_exit()"]
        end

        subgraph SymResolution ["Symbol Resolution (symbols.c)"]
            KprobeInit["rkd_symbols_init()<br/>(kprobe on kallsyms_lookup_name)"]
            Lookup["rkd_lookup_name()"]
            KprobeExit["rkd_symbols_exit()"]
        end

        subgraph BaselineSubsys ["Baseline Capture (baseline.c)"]
            BaseCapture["rkd_baseline_capture()"]
            BaseFree["rkd_baseline_free()"]
            BaseCheck["rkd_baseline_check_entry()"]
            SysTable[("Kernel sys_call_table")]
            TextBounds[("Kernel _stext / _etext")]
        end

        subgraph ProcessSubsys ["Process Detector (process.c)"]
            ProcInit["rkd_process_init()"]
            ScanWork["rkd_scan_once() [delayed_work]"]
            ProcExit["rkd_process_exit()"]
            ViewA["View A: for_each_process + for_each_thread"]
            ViewB["View B: find_task_by_vpid() direct index"]
            HysteresisFilter{"2-Scan Persistence Check"}
        end
    end

    DeployScript -->|rsync + ssh| Init
    Init -->|1. bootstrap| KprobeInit
    Init -->|2. snapshot| BaseCapture
    Init -->|3. launch| ProcInit

    BaseCapture -->|resolve| Lookup
    Lookup -->|read addr| SysTable
    Lookup -->|read addr| TextBounds

    ProcInit -->|resolve find_task_by_vpid| Lookup
    ProcInit -->|schedule| ScanWork
    ScanWork --> ViewA
    ScanWork --> ViewB
    ViewA --> HysteresisFilter
    ViewB --> HysteresisFilter
    HysteresisFilter -->|Confirmed Hidden| Alert["pr_warn: CONFIRMED hidden process"]
    ScanWork -.->|re-arm interval| ScanWork

    Exit --> ProcExit
    Exit --> BaseFree
    Exit --> KprobeExit
```

---

### 3.2 Cross-View Diff Hidden Process Detection Flow

```mermaid
sequenceDiagram
    autonumber
    participant WQ as Kernel Workqueue
    participant Scan as rkd_scan_once()
    participant TaskList as Process Task List (View A)
    participant PIDTree as PID Hash Table (View B)
    participant Prev as rkd_prev_hidden (Buffer)
    participant Log as Kernel Ring Buffer (dmesg)

    WQ->>Scan: Fire delayed_work (interval: 10s)
    Note over Scan: Allocate tasklist_bitmap and cur_hidden

    rect rgb(240, 248, 255)
        Note over Scan,TaskList: View A: Walk Task Hierarchy
        Scan->>TaskList: rcu_read_lock()
        loop for_each_process & for_each_thread
            TaskList-->>Scan: Record thread PID in tasklist_bitmap
        end
        Scan->>TaskList: rcu_read_unlock()
    end

    rect rgb(255, 250, 240)
        Note over Scan,PIDTree: View B: Direct PID Index Probe
        loop PID = 1 to 32767
            Scan->>PIDTree: find_task_by_vpid(pid)
            alt Exists in PIDTree AND Missing in tasklist_bitmap
                Scan->>Scan: set_bit(pid, cur_hidden)
            end
        end
    end

    rect rgb(245, 255, 245)
        Note over Scan,Prev: Hysteresis / Persistence Validation
        loop PID = 1 to 32767
            alt test_bit(cur_hidden) AND test_bit(rkd_prev_hidden)
                Scan->>Log: pr_warn("CONFIRMED hidden process: pid=%d comm=%s")
            end
        end
        Scan->>Prev: Copy cur_hidden to rkd_prev_hidden
    end

    Scan->>WQ: schedule_delayed_work(&rkd_scan_work, 10s)
```

---

### 3.3 Graphify Knowledge Graph Subgraph

Derived from [`graphify-out/graph.json`](file:///home/cj/Projects/root-sentry/root-sentry/graphify-out/graph.json):

```mermaid
graph LR
    subgraph C1 ["Lifecycle and Symbol Resolution"]
        rkdetect_init["rkdetect_init()"]
        rkdetect_exit["rkdetect_exit()"]
        rkd_symbols_init["rkd_symbols_init()"]
        rkd_symbols_exit["rkd_symbols_exit()"]
    end

    subgraph C2 ["Baseline Capture & Trust"]
        RootSentry["Root Sentry (README.md)"]
        BaseCapConcept["Baseline Capture (NOTES.md)"]
        TrustCaveat["Chain of Trust Caveat (NOTES.md)"]
        rkd_baseline_capture["rkd_baseline_capture()"]
        rkd_lookup_name["rkd_lookup_name()"]
    end

    subgraph C0 ["Hidden Process Scanner"]
        ProcDoc["Hidden Process Detector (NOTES.md)"]
        rkd_process["process.c"]
        rkd_scan_once["rkd_scan_once()"]
        rkd_process_init["rkd_process_init()"]
        rkd_process_exit["rkd_process_exit()"]
    end

    subgraph C4 ["Syscall Verification & Boundaries"]
        SyscallBoundary["Syscall Table Boundary (NOTES.md)"]
        TextHashRationale["Text Check Rationale (NOTES.md)"]
        rkd_baseline["baseline.c"]
        rkd_baseline_check["rkd_baseline_check_entry()"]
        rkd_baseline_free["rkd_baseline_free()"]
    end

    subgraph C6 ["Deployment"]
        DeploySh["deploy.sh"]
    end

    %% Inter-community relationships
    rkdetect_init -->|calls| rkd_symbols_init
    rkdetect_init -->|calls| rkd_baseline_capture
    rkdetect_init -->|calls| rkd_process_init
    rkdetect_exit -->|calls| rkd_process_exit
    rkdetect_exit -->|calls| rkd_baseline_free
    rkdetect_exit -->|calls| rkd_symbols_exit

    rkd_baseline_capture -->|uses| rkd_lookup_name
    rkd_process_init -->|uses| rkd_lookup_name
    rkd_process_init -->|schedules| rkd_scan_once

    BaseCapConcept -->|references| rkd_baseline_capture
    TrustCaveat -->|rationale_for| rkd_baseline_capture
    ProcDoc -->|references| rkd_scan_once
    SyscallBoundary -->|rationale_for| rkd_baseline
    TextHashRationale -->|rationale_for| rkd_baseline
    RootSentry -->|conceptually_related_to| BaseCapConcept
    DeploySh -->|syncs and builds| rkdetect_init
```

---

## 4. Graphify Communities & Central God Nodes

Analysis generated from community detection in [`graphify-out/graph.json`](file:///home/cj/Projects/root-sentry/root-sentry/graphify-out/graph.json):

1. **Central God Nodes** (Key orchestrating symbols):
   - `rkdetect_init()`: 6 edges — Central entry bridge across symbol resolution, baseline capture, and process scanning.
   - `rkd_baseline_capture()`: 5 edges — Bridges symbol lookup with documentation trust boundaries and memory management.
   - `rkdetect_exit()`: 4 edges — Module exit coordinator.
   - `rkd_lookup_name()`: 3 edges — Critical kernel symbol resolution primitive.
   - `rkd_scan_once()`: Primary detection loop for hidden processes.

2. **Graph Metric Summary**:
   - Total Nodes: **39**
   - Total Edges: **53**
   - Cohesion Clusters: **7 Communities**
   - Confidence: **77% EXTRACTED**, **23% INFERRED**

---

## 5. Visualizer & Reports

- **Interactive Visualizer (Browser)**: Open [`graphify-out/graph.html`](file:///home/cj/Projects/root-sentry/root-sentry/graphify-out/graph.html) in your browser to explore the 2D/3D physics-directed graph.
- **Graph Report**: See [`graphify-out/GRAPH_REPORT.md`](file:///home/cj/Projects/root-sentry/root-sentry/graphify-out/GRAPH_REPORT.md) for full centrality stats, surprising links, and knowledge gaps.
