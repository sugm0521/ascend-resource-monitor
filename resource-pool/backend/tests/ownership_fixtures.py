"""Explicit in-process machine isolation; no environment/CLI production bypass."""
import contextlib
from pathlib import Path
from unittest.mock import patch
from gate import machine_ownership as ownership


@contextlib.contextmanager
def isolated_machine(root, machine_id="1234567890abcdef1234567890abcdef"):
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    identity = root / "machine-id"
    identity.write_text(machine_id + "\n", encoding="ascii")
    with patch.object(ownership, "REGISTRY_PATH", root / "registry" / "host-ownership.json"), \
         patch.object(ownership, "MACHINE_ID_PATH", identity), \
         patch.object(ownership, "LEGACY_BACKEND_ROOTS", ()), \
         patch.object(ownership, "SYSTEMD_DIRECTORIES", ()), \
         patch.object(ownership, "PROC_ROOT", root / "proc"):
        yield ownership
