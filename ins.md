Project Report: Kernel-Level Rootkit Detector with Tiered Response Engine
Purpose of this document: This is a handoff/continuation report for an AI assistant picking up this project in a new session. It captures project scope, all environment decisions made, exact current state, what has been verified working, and the specific next steps. Read this fully before taking any action — several steps below depend on exact prior decisions (kernel version, network topology, hostnames) that must not be silently changed.

1. Project Definition
Title: Kernel-Level Rootkit Detector with Tiered Response Engine: A Detect-and-Respond LKM for Linux Rootkit Defense

Type: BTech final-year cybersecurity project (solo, not the collaborative kernel-security-project the user has in a separate, unrelated effort).

One-line summary: A Linux Kernel Module (LKM) that performs cross-view detection of hidden processes, hidden network connections, and hooked sys_call_table entries, paired with a tiered, fail-safe response engine (alert → quarantine → restore) rather than detection-only.

Explicit non-goals (state these in the eventual write-up, do not try to solve them): eBPF-only rootkits, firmware/hardware implants, and a same-privilege attacker who specifically targets this detector itself. "Not universal rootkit immunity" is the intended framing.

Six-phase roadmap (original plan, 16 weeks)
Foundations & Baseline (Weeks 1-3) — symbol resolution, baseline capture.
Detection Engine (Weeks 4-7) — hidden processes, hidden connections, syscall table integrity, hidden modules.
Response Engine (Weeks 8-10) — Tier 1 alert, Tier 2 quarantine, Tier 3 restore, confidence-scoring dispatcher.
Self-Protection & Hardening (Weeks 11-12) — protect own module, signed control channel, rate-limiting.
Evaluation (Weeks 13-14) — test against real rootkits (Diamorphine, Reptile), measure detection rate / false positives / latency / overhead.
Report & Defense (Weeks 15-16) — write-up and demo.
Full original roadmap text and the reference-paper list live in the user's uploaded rootkit-detector-project.md (not reproduced here in full — ask the user to re-share if needed, or regenerate from this report's phase summaries, which cover the technical substance).

2. Environment — Decided and Fixed (do not silently change these)
Item	Value
Dev host OS	Arch Linux, Wayland
Dev host hostname	potato
Host virtualization	QEMU/KVM via libvirt, qemu:///system (NOT qemu:///session — see Pitfall #2 below)
VM name (libvirt)	rk-dev
VM OS	Ubuntu Server 24.04 LTS
VM hostname	tomato (user typed this during install; does not match the libvirt VM name rk-dev — this mismatch is cosmetic only, not a bug)
VM kernel	6.8.0-146-generic — pinned via apt-mark hold linux-image-generic linux-headers-generic linux-generic
VM username	ryder (has sudo rights)
VM disk	/var/lib/libvirt/images/rk-dev.qcow2, qcow2 format, 20G max (sparse, grows as needed)
VM IP	192.168.122.105 on the libvirt default NAT network (DHCP lease — could change on reboot; re-check with ip a on the VM if SSH stops resolving)
SSH access	Key-based, working. Arch ~/.ssh/config has a Host rk-dev alias → ssh rk-dev connects directly as ryder
Deploy workflow	Edit code on Arch in ~/rkdetect/, rsync -av ~/rkdetect/ rk-dev:~/rkdetect/, then ssh rk-dev and build there
Why kernel 6.8 specifically matters: Starting with kernel 6.9, x86_64 syscall dispatch moved from the classic sys_call_table array to a switch based dispatcher (x64_sys_call). This detector's syscall-table approach is only meaningful on kernels that still use the table. Do not let the VM auto-update past this boundary — the apt-mark hold above is what prevents that; verify it's still in place if resuming after a long gap.

Networks
default — libvirt NAT network, used by rk-dev for normal internet access (apt, etc.). Already created and working.
rk-isolated — planned but not yet created. Will be a no-forward, host-only libvirt network for the eventual rootkit-testing VM (rk-test), so test rootkits never reach the real internet. See Section 4, item 2.
3. Pitfalls Already Hit and Resolved (do not re-debug these — just apply the fix if symptoms recur)
libvirt-qemu can't read files under /home/<user>/. Fix applied: VM disk and installer ISO live in /var/lib/libvirt/images/, owned by libvirt-qemu:libvirt-qemu, not in ~/vms/. Any new disk/ISO for this project should go there too, not in the home directory.

virsh with no explicit connection silently talks to qemu:///session (a separate, empty, per-user libvirt instance) instead of the system-wide qemu:///system where the actual VM lives. Fix applied: ~/.bashrc (or ~/.zshrc) on Arch has export LIBVIRT_DEFAULT_URI="qemu:///system". If virsh list --all ever comes back suspiciously empty, check this env var first before assuming something is broken.

Docker's iptables FORWARD chain (policy DROP) blocks all libvirt bridge traffic. Docker inserts its own DOCKER-USER/DOCKER-FORWARD chains and nothing else gets through the default-drop FORWARD policy, including the virbr0 bridge libvirt uses. This caused total VM internet failure (installer couldn't reach any mirror). Fix applied: a persistent systemd oneshot unit /etc/systemd/system/docker-libvirt-forward.service inserts iptables -I DOCKER-USER -i virbr0 -j ACCEPT and the -o reverse rule at every boot. This fix is virbr0-specific. When the rk-isolated network is created (different bridge name), this same problem will likely recur for that bridge and will need its own rule or an extension of this service.

ssh/ssh-copy-id on the Arch host failed with ssh_askpass: exec(/usr/lib/ssh/ssh-askpass): No such file or directory even in a plain terminal with $DISPLAY set but no askpass binary installed, combined with read_passphrase: can't open /dev/tty: Permission denied. Root cause not fully identified (terminal is plain bash/xterm, permissions on the tty device were normal) — worked around rather than fixed. Working pattern: interactive password-based SSH from this Arch host is unreliable; prefer key-based auth exclusively. The key was installed successfully by manually appending the Arch host's ~/.ssh/id_ed25519.pub content into ~/.ssh/authorized_keys on the VM via the libvirt console (virt-viewer rk-dev), not via ssh-copy-id. If a second VM needs key auth set up later, use this manual-append method via console rather than ssh-copy-id/password SSH from this specific Arch host, unless the askpass issue gets independently root-caused.

VM boot order got stuck on <boot dev='cdrom'/> with no media attached, producing "No bootable device" after install completed and the ISO was detached. Fixed by virsh edit rk-dev and setting <boot dev='hd'/> in the <os> block. Current <os> block boots from hd only — correct for normal operation. If the ISO is ever reattached for any reason (e.g. reinstalling), remember to flip this back to cdrom first or add both boot entries.

No vi/vim on this Arch install. Use nano, or prefix commands with EDITOR=nano (e.g. EDITOR=nano virsh edit rk-dev).

4. Current State of the Code (Phase 1 — verified working)
Repo lives at ~/rkdetect/ on the Arch host, synced to ~/rkdetect/ on the VM via rsync -av ~/rkdetect/ rk-dev:~/rkdetect/.

rkdetect/
├── kmod/
│   ├── Makefile       — Kbuild wrapper; targets: all, clean, load, unload, reload, log
│   ├── rkdetect.h      — shared struct/prototype declarations
│   ├── symbols.c       — kprobe-based resolution of kallsyms_lookup_name
│   ├── baseline.c       — captures sys_call_table snapshot + _stext/_etext bounds
│   └── main.c           — module init/exit, wires symbols.c + baseline.c together
├── deploy/
│   └── deploy.sh        — rsync + remote build/reload script (uses `virsh domifaddr`
│                           to find VM IP — NOTE: written before the `rk-dev` SSH
│                           alias existed; still functional but redundant with it)
└── docs/
    ├── NOTES.md          — original phase-tracking notes (superseded in detail by
    │                        this REPORT.md, but kept for the caveats list)
    └── REPORT.md          — this file
What's implemented
rkd_symbols_init() / rkd_lookup_name() (symbols.c): registers a temporary kprobe on kallsyms_lookup_name purely to read its resolved address (the probe handler never actually fires), unregisters it immediately, then uses the recovered function pointer for all subsequent symbol lookups. Required because kallsyms_lookup_name itself stopped being exported to modules as of kernel 5.7.

rkd_baseline_capture() (baseline.c): resolves sys_call_table, _stext, _etext via the above. Copies the first RKD_MAX_SYSCALLS (450, hardcoded — not derived from an exported constant, verify against /usr/include/asm/unistd_64.h on the VM if syscalls run past this on a kernel update) syscall table entries into a kmalloc'd snapshot array. rkd_baseline_check_entry() exists as a comparison primitive but is not yet called from anywhere (no detector wired up yet — that's Phase 2).

main.c: module_init calls symbol init then baseline capture, logs success; module_exit tears both down cleanly.

Verified behavior (actual dmesg output from a real load, kernel 6.8.0-146)
rkdetect: loading out-of-tree module taints kernel.
rkdetect: module verification failed: signature and/or required key missing - tainting kernel
rkdetect: loading (phase 1: baseline only)
rkdetect: kallsyms_lookup_name resolved at ffffffffb0433e30
rkdetect: baseline captured: table=ffffffffb1800320 text=[ffffffffb0200000-ffffffffb1800000] entries=450
rkdetect: loaded successfully
The two "tainting kernel" lines are expected/harmless (any unsigned out-of-tree module triggers them — relevant later for Secure Boot signing in Phase 4, not an error now).

lsmod | grep rkdetect confirmed the module resident (12288 bytes, 0 dependents).

Known deliberate design decisions (do not "fix" these without discussion)
.text is NOT hashed in full. The kernel patches its own text at runtime (alternatives, jump labels, ftrace, kprobes), so whole-section hashing would produce constant false positives. Only syscall table pointer values and (later) function-prologue checks are used.
A finding should require persistence across two scans before being trusted (planned for the hidden-process detector in Phase 2, not yet implemented) — avoids false positives from naturally short-lived processes.
Tier 3 (syscall restoration) will need set_memory_rw/set_memory_ro around the write, NOT CR0 write-protect-bit toggling — modern kernels pin CR0.WP and that approach is unreliable/dangerous.
Tier 2 (quarantine) will use cgroup v2 freezer + nftables cgroup-match egress drop, NOT seccomp — seccomp cannot be applied to another process from outside, which the original roadmap's "seccomp fallback" wording incorrectly implied was possible.
5. Immediate Next Steps (in order — do these before writing any new detector code)
Confirm clean module unload (was requested, not yet confirmed back by the user as of this report):

ssh rk-dev
cd ~/rkdetect/kmod
sudo rmmod rkdetect
dmesg | tail -5      # expect a clean "rkdetect: unloaded" line
lsmod | grep rkdetect  # expect no output
Snapshot this working state (also requested, not yet confirmed done). Run on Arch, not inside SSH:

virsh shutdown rk-dev
# wait until `virsh list --all` shows rk-dev as "shut off"
virsh snapshot-create-as rk-dev phase1-baseline-ok \
  --description "Phase 1 complete: symbol resolution + baseline capture working on kernel 6.8.0-146"
virsh start rk-dev
This is the rollback point before Phase 2 code (which walks live kernel process lists and carries real crash risk) gets tested.

Only after 1 and 2 are confirmed, proceed to Phase 2, detector 1: hidden process detection — cross-view diff between a raw for_each_process kernel-side walk and userspace's view via /proc. Implementation notes already agreed for this detector:

Walk for_each_process under correct RCU/tasklist locking.
Cross-check against /proc readdir and direct stat on candidate PIDs (direct path access defeats getdents-hooking rootkits like Diamorphine).
Require a finding to persist across two scans before raising it, to avoid flagging short-lived processes.
Expose findings to userspace via a chardev (not yet created — will be needed for this detector and all subsequent ones).
Still pending from the original plan, not yet started: isolated rk-isolated libvirt network and the rk-test VM clone (for later rootkit testing), the collector VM/process for off-box logging, and the userspace daemon (daemon/ directory exists but is empty).

6. Open Questions for the User (ask if resuming and these are still unanswered)
Does the user want the userspace daemon in Python or C? (Roadmap doc suggested Python for speed of development; not yet decided explicitly.)
Has RKD_MAX_SYSCALLS (450) been checked against this specific VM's /usr/include/asm/unistd_64.h? Not yet done.
Timeline check: original roadmap was 16 weeks from an unspecified start date — worth confirming how much of that window remains, since Phase 1 took longer than planned due to environment setup (expected for a first-time VM/kernel-dev setup, not a scope problem).
