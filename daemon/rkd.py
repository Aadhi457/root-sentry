#!/usr/bin/env python3
"""
rkd.py — rkdetect userspace daemon

Communicates with the /dev/rkdetect character device via ioctl to:
  - Periodically trigger process-detection scans
  - Drain and log confirmed hidden-process findings
  - Check sys_call_table integrity on demand

Usage
-----
    sudo python3 rkd.py [--interval SECS] [--log FILE] [--once]

Arguments
---------
  --interval SECS   Scan interval in seconds (default: 30)
  --log FILE        Append findings to FILE instead of stdout
  --once            Run one scan, print results, and exit
  --check-sct       Check syscall-table integrity then exit
  --verbose         Print debug output

Requirements
------------
  - Linux kernel with rkdetect.ko loaded
  - /dev/rkdetect present and accessible (root required)
  - Python 3.8+
  - No external dependencies (uses only stdlib: ctypes, fcntl, struct,
    argparse, logging, signal, time)
"""

import argparse
import ctypes
import fcntl
import logging
import os
import signal
import struct
import sys
import time
from datetime import datetime

# --------------------------------------------------------------------------- #
# Constants mirrored from rkdetect.h                                          #
# --------------------------------------------------------------------------- #

DEVPATH        = "/dev/rkdetect"
TASK_COMM_LEN  = 16
RKD_MAX_PIDS   = 8192

# IOC magic and numbers
RKD_IOC_MAGIC   = ord('R')
IOC_NONE        = 0
IOC_READ        = 2

def _IOC(direction, magic, nr, size):
    return ((direction << 30) | (magic << 8) | (nr) | (size << 16))

def _IO(magic, nr):
    return _IOC(IOC_NONE, magic, nr, 0)

def _IOR(magic, nr, size):
    return _IOC(IOC_READ, magic, nr, size)


# RKD_IOC_SCAN: _IO('R', 1)
RKD_IOC_SCAN = _IO(RKD_IOC_MAGIC, 1)

# RKD_IOC_GET_PROCS: _IO('R', 2)  — data transfer done via copy_to_user
# struct rkd_hidden_proc layout (matches kernel struct, no compiler padding):
#   int32  pid        (4 bytes)
#   char   comm[16]  (16 bytes)
#   int32  hit_count  (4 bytes)
#   Total: 24 bytes per entry
RKD_IOC_GET_PROCS = _IO(RKD_IOC_MAGIC, 2)
PROC_STRUCT_FMT  = "=i16si"
PROC_STRUCT_SIZE = struct.calcsize(PROC_STRUCT_FMT)   # 24 bytes
PROCS_BUF_SIZE   = PROC_STRUCT_SIZE * RKD_MAX_PIDS

# RKD_IOC_CHECK_SCT: _IOR('R', 3, int)
RKD_IOC_CHECK_SCT = _IOR(RKD_IOC_MAGIC, 3, ctypes.sizeof(ctypes.c_int))

# --------------------------------------------------------------------------- #
# Device interaction                                                           #
# --------------------------------------------------------------------------- #

def open_device():
    """Open /dev/rkdetect; raise PermissionError / FileNotFoundError."""
    if not os.path.exists(DEVPATH):
        raise FileNotFoundError(
            f"{DEVPATH} not found — is rkdetect.ko loaded? "
            "Try: sudo insmod kmod/rkdetect.ko"
        )
    return open(DEVPATH, "rb")


def trigger_scan(fd):
    """Send RKD_IOC_SCAN ioctl.  Returns ioctl return value (0 on success)."""
    return fcntl.ioctl(fd, RKD_IOC_SCAN, 0)


def drain_procs(fd):
    """
    Drain confirmed hidden-process findings via RKD_IOC_GET_PROCS.

    Returns a list of dicts with keys: pid, comm, hit_count.
    """
    buf = ctypes.create_string_buffer(PROCS_BUF_SIZE)
    n = fcntl.ioctl(fd, RKD_IOC_GET_PROCS, buf)

    findings = []
    for i in range(n):
        offset = i * PROC_STRUCT_SIZE
        pid, comm_b, hit = struct.unpack_from(PROC_STRUCT_FMT, buf, offset)
        findings.append({
            "pid":       pid,
            "comm":      comm_b.rstrip(b"\x00").decode("utf-8", errors="replace"),
            "hit_count": hit,
        })
    return findings


def check_sct(fd):
    """
    Run sys_call_table integrity check.
    Returns the number of hooked entries (0 = clean).
    """
    buf = ctypes.create_string_buffer(ctypes.sizeof(ctypes.c_int))
    fcntl.ioctl(fd, RKD_IOC_CHECK_SCT, buf)
    (hooked,) = struct.unpack("=i", buf.raw)
    return hooked


# --------------------------------------------------------------------------- #
# Main daemon logic                                                            #
# --------------------------------------------------------------------------- #

_running = True


def _handle_signal(signum, frame):
    global _running
    logging.info("rkd: caught signal %d, shutting down", signum)
    _running = False


def setup_logging(log_file=None, verbose=False):
    level = logging.DEBUG if verbose else logging.INFO
    handlers = [logging.StreamHandler(sys.stdout)]
    if log_file:
        handlers.append(logging.FileHandler(log_file, mode="a"))
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S",
        handlers=handlers,
    )


def run_once(fd, verbose=False):
    """Trigger one scan + drain and log results."""
    logging.debug("Triggering scan …")
    ret = trigger_scan(fd)
    if ret < 0:
        logging.error("Scan ioctl failed: %d", ret)
        return

    findings = drain_procs(fd)
    if not findings:
        logging.info("Scan complete — no hidden processes detected")
    else:
        logging.warning("ALERT: %d hidden process(es) found:", len(findings))
        for f in findings:
            logging.warning(
                "  HIDDEN pid=%-6d comm=%-16s consecutive_hits=%d",
                f["pid"], f["comm"], f["hit_count"]
            )


def main():
    parser = argparse.ArgumentParser(
        description="rkdetect userspace daemon — rootkit process monitor"
    )
    parser.add_argument("--interval", type=float, default=30.0,
                        metavar="SECS",
                        help="Scan interval in seconds (default: 30)")
    parser.add_argument("--log", metavar="FILE",
                        help="Append log output to FILE")
    parser.add_argument("--once", action="store_true",
                        help="Run one scan then exit")
    parser.add_argument("--check-sct", action="store_true",
                        help="Check syscall-table integrity then exit")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable debug output")
    args = parser.parse_args()

    setup_logging(log_file=args.log, verbose=args.verbose)

    if os.geteuid() != 0:
        logging.error("rkd must be run as root (requires /dev/rkdetect access)")
        sys.exit(1)

    try:
        fd = open_device()
    except (FileNotFoundError, PermissionError) as e:
        logging.error("%s", e)
        sys.exit(1)

    # One-shot syscall-table check
    if args.check_sct:
        try:
            hooked = check_sct(fd)
        except OSError as e:
            logging.error("check-sct ioctl failed: %s", e)
            fd.close()
            sys.exit(1)

        if hooked == 0:
            logging.info("sys_call_table integrity OK — 0 hooked entries")
        else:
            logging.warning("ALERT: sys_call_table has %d hooked entrie(s)!", hooked)
        fd.close()
        sys.exit(0 if hooked == 0 else 1)

    # One-shot process scan
    if args.once:
        try:
            run_once(fd, verbose=args.verbose)
        except OSError as e:
            logging.error("ioctl error: %s", e)
        fd.close()
        sys.exit(0)

    # Continuous daemon mode
    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT,  _handle_signal)

    logging.info("rkd daemon starting (scan interval=%.1fs)", args.interval)

    while _running:
        try:
            run_once(fd, verbose=args.verbose)
        except OSError as e:
            logging.error("ioctl error: %s — retrying next interval", e)

        # Sleep in short increments so SIGTERM is handled promptly
        deadline = time.monotonic() + args.interval
        while _running and time.monotonic() < deadline:
            time.sleep(0.5)

    fd.close()
    logging.info("rkd daemon stopped")


if __name__ == "__main__":
    main()
