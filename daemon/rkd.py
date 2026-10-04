#!/usr/bin/env python3
"""
rkd.py — rkdetect userspace daemon & control CLI

Controls the rkdetect Kernel Module via /dev/rkdetect ioctl interface.
Supports Phase 1, Phase 2, and Phase 3 capabilities:
  - 4 Detectors: Hidden Processes, Hidden Modules, Hidden Sockets, Hooked Syscalls
  - Tiered Response Engine:
      Tier 1: Event Alert Drain & Logging
      Tier 2: Targeted Process Quarantine (SIGSTOP/SIGKILL)
      Tier 3: Syscall Table Memory Restoration
  - System Telemetry & Status Monitoring
"""

import argparse
import ctypes
import fcntl
import json
import logging
import os
import signal
import socket
import struct
import sys
import time

DEVPATH          = "/dev/rkdetect"
TASK_COMM_LEN    = 16
MODULE_NAME_LEN  = 56
RKD_MAX_PIDS     = 8192
RKD_MAX_MODULES  = 512
RKD_MAX_SOCKETS  = 4096
RKD_MAX_EVENTS   = 256

RKD_IOC_MAGIC    = ord('R')
IOC_NONE         = 0
IOC_WRITE        = 1
IOC_READ         = 2

def _IOC(direction, magic, nr, size):
    return ((direction << 30) | (magic << 8) | (nr) | (size << 16))

def _IO(magic, nr):
    return _IOC(IOC_NONE, magic, nr, 0)

def _IOR(magic, nr, size):
    return _IOC(IOC_READ, magic, nr, size)

def _IOW(magic, nr, size):
    return _IOC(IOC_WRITE, magic, nr, size)

# IOCTL codes matching rkdetect.h
RKD_IOC_SCAN           = _IO(RKD_IOC_MAGIC, 1)
RKD_IOC_GET_PROCS      = _IO(RKD_IOC_MAGIC, 2)
RKD_IOC_CHECK_SCT      = _IOR(RKD_IOC_MAGIC, 3, ctypes.sizeof(ctypes.c_int))
RKD_IOC_GET_MODS       = _IO(RKD_IOC_MAGIC, 4)
RKD_IOC_GET_NET        = _IO(RKD_IOC_MAGIC, 5)
RKD_IOC_RESTORE_SCT    = _IOR(RKD_IOC_MAGIC, 6, ctypes.sizeof(ctypes.c_int))
RKD_IOC_QUARANTINE_PID = _IOW(RKD_IOC_MAGIC, 7, ctypes.sizeof(ctypes.c_int))
RKD_IOC_GET_EVENTS     = _IO(RKD_IOC_MAGIC, 8)
RKD_IOC_GET_STATUS     = _IOR(RKD_IOC_MAGIC, 9, 32) # sizeof(struct rkd_status) = 8 * 4 bytes = 32

# Binary structure formats
# struct rkd_hidden_proc: pid(4), comm(16), hit_count(4) -> 24 bytes
PROC_STRUCT_FMT  = "=i16si"
PROC_STRUCT_SIZE = struct.calcsize(PROC_STRUCT_FMT)

# struct rkd_hidden_mod: name(56), base_addr(8), size(8), hit_count(4), pad(4) -> 80 bytes
MOD_STRUCT_FMT   = "=56sQQii"
MOD_STRUCT_SIZE  = struct.calcsize(MOD_STRUCT_FMT)

# struct rkd_hidden_sock: pid(4), comm(16), lip(4), lport(2), rip(4), rport(2), proto(4), hit(4) -> 40 bytes
SOCK_STRUCT_FMT  = "=i16s4sH4sHii"
SOCK_STRUCT_SIZE = struct.calcsize(SOCK_STRUCT_FMT)

# struct rkd_event: timestamp(8), threat(4), tier(4), confidence(4), pid(4), sc_nr(4), desc(128) -> 156 bytes
EVENT_STRUCT_FMT  = "=Qiiiii128s"
EVENT_STRUCT_SIZE = struct.calcsize(EVENT_STRUCT_FMT)

# struct rkd_status: 8 x uint32 -> 32 bytes
STATUS_STRUCT_FMT  = "=8I"
STATUS_STRUCT_SIZE = 32


def open_device():
    if not os.path.exists(DEVPATH):
        raise FileNotFoundError(
            f"{DEVPATH} not found — is rkdetect.ko loaded? "
            "Run: sudo insmod kmod/rkdetect.ko"
        )
    return open(DEVPATH, "rb")


def trigger_scan(fd):
    return fcntl.ioctl(fd, RKD_IOC_SCAN, 0)


def check_sct(fd):
    buf = ctypes.create_string_buffer(ctypes.sizeof(ctypes.c_int))
    fcntl.ioctl(fd, RKD_IOC_CHECK_SCT, buf)
    (hooked,) = struct.unpack("=i", buf.raw)
    return hooked


def restore_sct(fd):
    buf = ctypes.create_string_buffer(ctypes.sizeof(ctypes.c_int))
    fcntl.ioctl(fd, RKD_IOC_RESTORE_SCT, buf)
    (restored,) = struct.unpack("=i", buf.raw)
    return restored


def quarantine_pid(fd, pid):
    buf = struct.pack("=i", pid)
    return fcntl.ioctl(fd, RKD_IOC_QUARANTINE_PID, buf)


def get_status(fd):
    buf = ctypes.create_string_buffer(STATUS_STRUCT_SIZE)
    fcntl.ioctl(fd, RKD_IOC_GET_STATUS, buf)
    fields = struct.unpack(STATUS_STRUCT_FMT, buf.raw)
    return {
        "total_scans":            fields[0],
        "hooked_syscalls":        fields[1],
        "restored_syscalls":      fields[2],
        "hidden_procs_detected":  fields[3],
        "procs_quarantined":      fields[4],
        "hidden_mods_detected":   fields[5],
        "hidden_socks_detected":  fields[6],
        "total_alerts_emitted":   fields[7],
    }


def drain_procs(fd):
    buf = ctypes.create_string_buffer(PROC_STRUCT_SIZE * RKD_MAX_PIDS)
    n = fcntl.ioctl(fd, RKD_IOC_GET_PROCS, buf)
    findings = []
    for i in range(max(0, n)):
        pid, comm_b, hit = struct.unpack_from(PROC_STRUCT_FMT, buf, i * PROC_STRUCT_SIZE)
        findings.append({
            "pid": pid,
            "comm": comm_b.rstrip(b"\x00").decode("utf-8", errors="replace"),
            "hit_count": hit,
        })
    return findings


def drain_mods(fd):
    buf = ctypes.create_string_buffer(MOD_STRUCT_SIZE * RKD_MAX_MODULES)
    n = fcntl.ioctl(fd, RKD_IOC_GET_MODS, buf)
    findings = []
    for i in range(max(0, n)):
        name_b, base, size, hit, _ = struct.unpack_from(MOD_STRUCT_FMT, buf, i * MOD_STRUCT_SIZE)
        findings.append({
            "name": name_b.rstrip(b"\x00").decode("utf-8", errors="replace"),
            "base_addr": hex(base),
            "size": size,
            "hit_count": hit,
        })
    return findings


def drain_socks(fd):
    buf = ctypes.create_string_buffer(SOCK_STRUCT_SIZE * RKD_MAX_SOCKETS)
    n = fcntl.ioctl(fd, RKD_IOC_GET_NET, buf)
    findings = []
    for i in range(max(0, n)):
        pid, comm_b, lip_b, lport, rip_b, rport, proto, hit = struct.unpack_from(
            SOCK_STRUCT_FMT, buf, i * SOCK_STRUCT_SIZE
        )
        findings.append({
            "pid": pid,
            "comm": comm_b.rstrip(b"\x00").decode("utf-8", errors="replace"),
            "local_ip": socket.inet_ntoa(lip_b),
            "local_port": socket.ntohs(lport),
            "remote_ip": socket.inet_ntoa(rip_b),
            "remote_port": socket.ntohs(rport),
            "protocol": "TCP" if proto == 6 else "UDP",
            "hit_count": hit,
        })
    return findings


def drain_events(fd):
    buf = ctypes.create_string_buffer(EVENT_STRUCT_SIZE * RKD_MAX_EVENTS)
    n = fcntl.ioctl(fd, RKD_IOC_GET_EVENTS, buf)
    events = []
    tier_map = {1: "ALERT", 2: "QUARANTINE", 3: "RESTORE"}
    threat_map = {1: "HOOKED_SYSCALL", 2: "HIDDEN_PROC", 3: "HIDDEN_MODULE", 4: "HIDDEN_SOCKET"}

    for i in range(max(0, n)):
        ts, threat, tier, conf, pid, sc_nr, desc_b = struct.unpack_from(
            EVENT_STRUCT_FMT, buf, i * EVENT_STRUCT_SIZE
        )
        events.append({
            "timestamp_ns": ts,
            "threat": threat_map.get(threat, f"UNKNOWN_{threat}"),
            "tier": tier_map.get(tier, f"TIER_{tier}"),
            "confidence": conf,
            "target_pid": pid,
            "syscall_nr": sc_nr,
            "description": desc_b.rstrip(b"\x00").decode("utf-8", errors="replace"),
        })
    return events


_running = True

def _handle_signal(signum, frame):
    global _running
    logging.info("rkd: caught signal %d, stopping daemon...", signum)
    _running = False


def main():
    parser = argparse.ArgumentParser(
        description="rkdetect Userspace Daemon & Defense Console (Phases 1-3)"
    )
    parser.add_argument("--scan", action="store_true",
                        help="Trigger full scan across all 4 detectors and display findings")
    parser.add_argument("--status", action="store_true",
                        help="Query overall telemetry counters and response statistics")
    parser.add_argument("--restore", action="store_true",
                        help="Trigger Tier 3 restoration of all hooked syscalls")
    parser.add_argument("--quarantine", type=int, metavar="PID",
                        help="Trigger Tier 2 quarantine against target PID")
    parser.add_argument("--events", action="store_true",
                        help="Drain and display security alert events")
    parser.add_argument("--interval", type=float, default=30.0, metavar="SECS",
                        help="Daemon periodic scan interval (default: 30s)")
    parser.add_argument("--daemon", action="store_true",
                        help="Run continuously as monitor daemon")
    parser.add_argument("--json", action="store_true",
                        help="Format output as structured JSON")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable verbose debugging logs")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S"
    )

    if not any([args.scan, args.status, args.restore, args.quarantine, args.events, args.daemon]):
        args.scan = True

    try:
        fd = open_device()
    except Exception as e:
        logging.error("Failed to connect to /dev/rkdetect: %s", e)
        sys.exit(1)

    try:
        if args.status:
            st = get_status(fd)
            if args.json:
                print(json.dumps(st, indent=2))
            else:
                print("\n=== rkdetect System Status & Telemetry ===")
                for k, v in st.items():
                    print(f"  {k:25s}: {v}")
                print("==========================================\n")
            return

        if args.restore:
            restored = restore_sct(fd)
            print(f"[Tier 3 Restore] Successfully restored {restored} hooked syscall(s).")
            return

        if args.quarantine:
            ret = quarantine_pid(fd, args.quarantine)
            print(f"[Tier 2 Quarantine] Quarantined PID {args.quarantine} (status={ret}).")
            return

        if args.events:
            events = drain_events(fd)
            if args.json:
                print(json.dumps(events, indent=2))
            else:
                print(f"\n=== Security Alert Log ({len(events)} events) ===")
                for ev in events:
                    print(f"[{ev['tier']}] [{ev['threat']}] (conf={ev['confidence']}%) {ev['description']}")
                print("==================================================\n")
            return

        if args.scan:
            trigger_scan(fd)
            procs = drain_procs(fd)
            mods  = drain_mods(fd)
            socks = drain_socks(fd)
            hooked = check_sct(fd)
            events = drain_events(fd)

            report = {
                "scan_time": time.time(),
                "hooked_syscalls": hooked,
                "hidden_processes": procs,
                "hidden_modules": mods,
                "hidden_sockets": socks,
                "alerts": events,
            }

            if args.json:
                print(json.dumps(report, indent=2))
            else:
                print("\n================= rkdetect Multi-Vector Scan =================")
                print(f"[*] Syscall Table Integrity: {hooked} hooked entries detected")
                print(f"[*] Hidden Processes:        {len(procs)} confirmed finding(s)")
                for p in procs:
                    print(f"    - PID {p['pid']:<6d} comm='{p['comm']}' (hits={p['hit_count']})")
                print(f"[*] Hidden Kernel Modules:   {len(mods)} confirmed finding(s)")
                for m in mods:
                    print(f"    - Module '{m['name']}' (hits={m['hit_count']})")
                print(f"[*] Hidden Network Sockets:  {len(socks)} confirmed finding(s)")
                for s in socks:
                    print(f"    - {s['protocol']} {s['local_ip']}:{s['local_port']} -> {s['remote_ip']}:{s['remote_port']} (PID {s['pid']} {s['comm']})")
                print(f"[*] Response Alerts Emitted: {len(events)}")
                for ev in events:
                    print(f"    - [{ev['tier']}] ({ev['confidence']}%) {ev['description']}")
                print("==============================================================\n")
            return

        if args.daemon:
            signal.signal(signal.SIGTERM, _handle_signal)
            signal.signal(signal.SIGINT,  _handle_signal)
            logging.info("rkdetect monitor daemon active (interval=%.1fs)", args.interval)

            while _running:
                trigger_scan(fd)
                events = drain_events(fd)
                for ev in events:
                    logging.warning("[%s] Threat=%s Conf=%d%%: %s",
                                    ev["tier"], ev["threat"], ev["confidence"], ev["description"])
                deadline = time.monotonic() + args.interval
                while _running and time.monotonic() < deadline:
                    time.sleep(0.5)

    finally:
        fd.close()


if __name__ == "__main__":
    main()
