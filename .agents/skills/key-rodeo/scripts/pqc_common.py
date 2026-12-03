"""Shared report paths and atomic writes for the local scanner and scorer."""
import json
import os
import re
import shutil
import stat
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

import fcntl

PROFILES = ("nist-8547", "cnsa2")
EXCLUDED = {".git", ".hg", ".svn", "node_modules", "vendor", ".venv", "dist",
            "build", ".pqc-shield", "__pycache__", ".terraform", "target"}
CATEGORIES = {"P0": "BROKEN_NOW", "P1": "HNDL_CRITICAL",
              "P2": "TNFL_SIGNATURES", "P3": "LEGACY_CONTAINMENT"}


def now(timespec="seconds"):
    return datetime.now(timezone.utc).isoformat(timespec=timespec).replace("+00:00", "Z")


def evidence_time(value):
    observed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if observed.utcoffset() is None:
        raise ValueError("Evidence timestamps require a time zone.")
    return observed.astimezone(timezone.utc)


def stable_hash(*parts):
    return sha256(json.dumps(parts, ensure_ascii=True).encode()).hexdigest()


def trusted_executable(name, target=None):
    for part in os.get_exec_path():
        if not Path(part).is_absolute():
            continue
        path = shutil.which(name, path=part)
        if path:
            resolved = Path(path).resolve()
            if target is None or target not in resolved.parents:
                return str(resolved)
    return None


def reject_symlinks(path):
    system_aliases = {Path("/tmp"): Path("/private/tmp"), Path("/var"): Path("/private/var")}
    for part in (path, *path.parents):
        if part.is_symlink() and part.resolve() != system_aliases.get(part):
            raise ValueError("Report path cannot traverse a symbolic link.")


def report_paths(target, output_dir):
    target = Path(target).expanduser().resolve(strict=True)
    if not target.is_dir():
        raise ValueError("Target must be a local directory.")
    output = Path(output_dir).expanduser() if output_dir else target / ".pqc-shield"
    if not output.is_absolute():
        output = target / output
    if ".." in output.parts:
        raise ValueError("Use a normalized report path without parent directory segments.")
    reject_symlinks(output)
    output = output.resolve()
    if output == target or output in target.parents or any(
        part in {".git", ".hg", ".svn"} for part in output.parts
    ):
        raise ValueError("Use a dedicated output directory outside repository metadata.")
    return target, output


@contextmanager
def report_lock(output):
    output.mkdir(parents=True, exist_ok=True, mode=0o700)
    reject_symlinks(output)
    flags = os.O_CREAT | os.O_RDWR | os.O_NONBLOCK | os.O_NOFOLLOW
    with os.fdopen(os.open(output / ".lock", flags, 0o600), "r+") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Output lock must be a regular file.")
        fcntl.flock(handle, fcntl.LOCK_EX)
        yield


def read_json(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(path, flags), encoding="utf-8") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("Report input must be a regular file.")
        return json.load(handle)


def read_baseline(path, profile):
    baseline = read_json(Path(path).expanduser())
    if baseline["profile"] != profile:
        raise ValueError("Baseline must use the same profile.")
    return baseline


def atomic_write(path, content):
    fd, pending = tempfile.mkstemp(prefix="." + path.name + "-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(pending, path)
    finally:
        if os.path.exists(pending):
            os.unlink(pending)


def write_json(path, value):
    atomic_write(path, json.dumps(value, ensure_ascii=True, indent=2) + "\n")


def deduplicate(findings):
    unique = {}
    for item in findings:
        key = item["id"]
        if key not in unique:
            unique[key] = dict(item, engines=sorted(set(item["engines"])))
        else:
            hit = unique[key]
            hit["engines"] = sorted(set(hit["engines"]) | set(item["engines"]))
    return list(unique.values())


def line_identity(lines, number):
    if not (1 <= number <= len(lines)):
        return None
    line = lines[number - 1].strip()
    return stable_hash(re.sub(r"\s+", " ", line)) if line else None


def finding(rule, profile, file, line, identity, occurrence=1, engine="builtin-python",
            algorithm=None):
    identity_key = stable_hash("context-v2", file, rule["rule_id"], identity)
    fingerprint = stable_hash(identity_key, occurrence)
    severity = rule["severity"]
    return {
        "id": "PQC-" + fingerprint[:12].upper(),
        "fingerprint": fingerprint,
        "identity_key": identity_key,
        "layer": rule["layer"],
        "severity": severity,
        "category": CATEGORIES[severity],
        "pqc_status": rule["pqc_status"],
        "algorithm": algorithm or rule["algorithm"],
        "file": file,
        "line": line,
        "snippet": "[redacted]",
        "rule_id": rule["rule_id"],
        "nsa_step": rule["nsa_step"],
        "recommendation": rule["cnsa2_replacement" if profile == "cnsa2" else "nist_replacement"],
        "compatibility_risk": rule["compatibility_risk"],
        "status": "open",
        "engines": [engine],
    }
