"""Bind a reviewed Git patch to a finding without retaining its contents."""
from hashlib import sha256
import os
from pathlib import Path
import stat
import subprocess

from pqc_common import trusted_executable


MAX_PATCH_BYTES = 4 * 1024 * 1024


def read_patch(path):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(Path(path).expanduser(), flags), "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise ValueError("The reviewed patch must be a regular file.")
        data = handle.read(MAX_PATCH_BYTES + 1)
    if not data or len(data) > MAX_PATCH_BYTES:
        raise ValueError("Use a nonempty Git patch of at most 4 MiB.")
    return data


def git_apply(target, data, *options):
    git = trusted_executable("git", target)
    if not git:
        raise ValueError("Git is required to check the reviewed patch.")
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull,
               GIT_CEILING_DIRECTORIES=str(target.parent), LC_ALL="C")
    try:
        return subprocess.run([git, "-c", "apply.ignoreWhitespace=no", "apply", *options, "-"],
                              cwd=target, input=data, capture_output=True, env=env,
                              timeout=10, check=False)
    except subprocess.TimeoutExpired as error:
        raise ValueError("Git timed out while checking the patch.") from error


def approval_metadata(target, path):
    data = read_patch(path)
    if git_apply(target, data, "--check").returncode:
        raise ValueError("The patch cannot be applied to the current files.")
    paths = set()
    for direction in ((), ("--reverse",)):
        listing = git_apply(target, data, "--numstat", "-z", *direction)
        if listing.returncode:
            raise ValueError("Cannot determine the files affected by the patch.")
        for entry in listing.stdout.split(b"\0"):
            if entry:
                paths.add(os.fsdecode(entry.split(b"\t", 2)[2]))
    if not paths:
        raise ValueError("The patch does not identify any affected file.")
    return {"sha256": sha256(data).hexdigest(), "paths": sorted(paths)}


def approval_status(target, candidate, path):
    if not candidate or candidate["status"] != "approved":
        return "No approved patch for the current candidate."
    recorded = candidate.get("decision", {}).get("patch", {})
    if not path or not recorded.get("sha256"):
        return "Patch approval scope could not be verified."
    try:
        data = read_patch(path)
        if sha256(data).hexdigest() != recorded["sha256"]:
            return "Patch changed since approval."
        if git_apply(target, data, "--check").returncode:
            return "Approved patch no longer applies to the current files."
    except (OSError, ValueError):
        return "Patch approval scope could not be verified."
    return "Patch matches the recorded approval and applies to the current files."
