"""Conservative PAM adapter: preserve original auth in a substack."""
import hashlib
from pathlib import Path
import re
import shlex
from .core import check


def analyze(path, main_raw=None):
    path = Path(path).absolute()
    directory, visited, hashes = path.parent, set(), {}

    def scan(file, supplied=None):
        file = file.resolve()
        check(file not in visited and len(visited) < 64, 409, "recursive_or_excessive_pam_includes")
        visited.add(file)
        raw = file.read_bytes() if supplied is None else supplied
        check(len(raw) < 131072, code="pam_file_too_large")
        hashes[str(file)] = hashlib.sha256(raw).hexdigest()
        types = set()
        for line in raw.decode("utf-8").splitlines():
            words = shlex.split(line, comments=True)
            if not words: continue
            check(not line.rstrip().endswith("\\"), 409, "pam_continuation_requires_manual_adapter")
            kind = words[0].lstrip("-")
            if kind == "@include":
                check(len(words) == 2 and re.fullmatch(r"[A-Za-z0-9_.-]+", words[1]), code="unsupported_pam_include")
                types |= scan(directory / words[1])
            else:
                check(kind in ("auth", "account", "password", "session"), code="unsupported_pam_rule")
                types.add(kind)
                if len(words) >= 3 and words[1] in ("include", "substack"):
                    check(re.fullmatch(r"[A-Za-z0-9_.-]+", words[2]), code="unsupported_pam_include")
                    scan(directory / words[2])
        visited.remove(file)
        return types

    scan(path, main_raw)
    raw = path.read_bytes() if main_raw is None else main_raw
    remaining, found_auth = [], False
    for line in raw.decode("utf-8").splitlines():
        words = shlex.split(line, comments=True)
        if not words:
            remaining.append(line); continue
        kind = words[0].lstrip("-")
        if kind == "auth":
            found_auth = True; continue
        if kind == "@include":
            included_types = scan(directory / words[1])
            if "auth" in included_types:
                check(included_types == {"auth"}, 409, "mixed_pam_include_requires_manual_adapter")
                found_auth = True; continue
        remaining.append(line)
    check(found_auth, 409, "existing_pam_auth_stack_required")
    return {"hashes": hashes, "remaining": remaining}


def wrapper(original_path, original_raw, auxiliary_name, python, helper, policy):
    info = analyze(original_path, original_raw)
    command = "pam_exec.so quiet seteuid %s -I %s %s" % (python, helper, policy)
    check(not any(any(c.isspace() for c in str(p)) for p in (python, helper, policy)), code="simple_executor_paths_required")
    lines = ["# SSH Gate: root source and lease checks; password stays in original PAM stack",
             "auth requisite " + command, "auth substack " + auxiliary_name,
             "auth requisite " + command, *info["remaining"], ""]
    return "\n".join(lines).encode(), info["hashes"]
