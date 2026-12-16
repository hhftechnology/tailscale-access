#!/usr/bin/env python3
"""Choose an immutable release tag from the checked-out repository."""

import re
import subprocess
import sys
from pathlib import Path


def git(*args):
    return subprocess.check_output(["git", *args], text=True).strip()


def is_ancestor(parent, child):
    result = subprocess.run(["git", "merge-base", "--is-ancestor", parent, child], check=False)
    if result.returncode not in (0, 1):
        result.check_returncode()
    return result.returncode == 0


def choose(track, sha):
    track_parts = re.fullmatch(r"([2-9]|[1-9][0-9]+)\.(0|[1-9][0-9]*)", track)
    if not track_parts:
        raise ValueError("release series must have major.minor form (major >= 2)")
    if not re.fullmatch(r"[a-f0-9]{40}", sha) or sha != git("rev-parse", "HEAD"):
        raise ValueError("release SHA must be the checked-out commit")
    major = track_parts[1]
    module = re.search(r"^module\s+(\S+)\s*$", Path("go.mod").read_text(), re.MULTILINE)
    if not module or not module[1].endswith(f"/v{major}"):
        raise ValueError("release major does not match the Go module suffix")

    releases = []
    for tag in git("tag", "--list", f"v{track}.*").splitlines():
        match = re.fullmatch(rf"v{re.escape(track)}\.(0|[1-9][0-9]*)", tag)
        if match:
            releases.append((int(match[1]), tag))
    if not releases:
        return f"v{track}.0"
    for _, tag in releases:
        if git("rev-parse", f"refs/tags/{tag}^{{commit}}") == sha:
            return tag
    last_patch, latest = max(releases)
    previous = git("rev-parse", f"refs/tags/{latest}^{{commit}}")
    if not is_ancestor(previous, sha):
        raise ValueError(f"{latest} is not an ancestor of the release commit")
    return f"v{track}.{last_patch + 1}"


if __name__ == "__main__":
    try:
        print(choose(*sys.argv[1:]))
    except (ValueError, TypeError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
