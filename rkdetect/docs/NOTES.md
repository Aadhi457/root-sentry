# rkdetect — project notes

## Environment
- Dev host: Arch Linux / Wayland — write code and orchestrate VMs here. Never `insmod` on the host.
- Dev/target VM: `rk-dev`, Ubuntu Server 24.04 LTS, kernel 6.8, kernel pinned with `apt-mark hold`.
- Isolated test VM: `rk-test`, clone of `rk-dev`, network `rk-isolated` (no internet) — rootkits run only here.
- Build/load only happens inside the VM. `./deploy/deploy.sh` syncs and rebuilds remotely.

## Current phase: 1 — Foundations & Baseline
- [x] Kbuild skeleton (`kmod/Makefile`)
- [x] kprobe-based symbol resolution (`kmod/symbols.c`)
- [x] Baseline capture: syscall table snapshot, `_stext`/`_etext` (`kmod/baseline.c`)
- [ ] Cross-check baseline against `/boot/System.map-$(uname -r)` (KASLR-adjusted)
- [ ] Make baseline read-only in memory after capture (`set_memory_ro`)

## Known caveats to carry into the write-up
- **Chain of trust**: this baseline is only as good as the moment it's captured. If a rootkit is already loaded before `rkdetect` is, the baseline itself is poisoned. Mitigate by loading via `modules-load.d` as early as possible, and state this limitation explicitly rather than overclaiming.
- **RKD_MAX_SYSCALLS** in `baseline.c` is a hardcoded upper bound (450), not derived from an exported constant. Verify against your target kernel's `unistd_64.h` and adjust if syscalls run past it.
- **Kernel 6.9+** moved x86_64 syscall dispatch off the table entirely (`x64_sys_call` switch). This detector's syscall-table approach is meaningful on 6.8 and earlier; note this boundary in the limitations section.
- `.text` hashing was in the original roadmap but is intentionally NOT implemented as "hash the whole section" — the kernel patches its own text at runtime (alternatives, jump labels, ftrace), which would cause constant false positives. Pointer-based checks only, for now.

## Next steps
1. `./deploy/deploy.sh` to build and load on `rk-dev`, confirm clean `dmesg` output with baseline numbers.
2. Snapshot `rk-dev` once this is confirmed stable (`virsh snapshot-create-as rk-dev phase1-baseline-ok`).
3. Start Phase 2: hidden process detector (cross-view diff).
