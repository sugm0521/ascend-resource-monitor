"""Conservative lease anchors. No service or authentication configuration I/O."""
import os
from pathlib import Path
import time


def boot_id():
    if os.name == "posix":
        try: return Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        except OSError: return "unavailable"
    return "unverified-non-linux"


def boottime():
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def anchor():
    return {"boot_id": boot_id(), "request_boottime": boottime()}


def deadline(clock, expires_at):
    # Starting from request send time, rather than response receipt time,
    # subtracts network delay instead of extending a delayed lease.
    return clock["request_boottime"] + max(0, expires_at - clock["server_time"])
