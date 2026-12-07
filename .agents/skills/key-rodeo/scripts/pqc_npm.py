"""Read installed npm package instances from package-lock v2 and v3."""
import json
from pathlib import PurePosixPath
import re


DEPENDENCY_FIELDS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
NODE_PACKAGE = re.compile(r"(?:^|/)node_modules/((?:@[^/]+/)?[^/]+)$")
PACKAGE_NAME = re.compile(r"(?:@[A-Za-z0-9_.~-]+/)?[A-Za-z0-9_.~-]+")
VERSION = re.compile(r"\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?")
JSON_KEY = r'^[ \t]*"([^"]+)"\s*:\s*\{'


def installed_package(packages, project, name):
    path = PurePosixPath(project)
    for parent in (path, *path.parents):
        candidate = (parent / "node_modules" / name).as_posix()
        if candidate in packages:
            return candidate
    return None


def direct_dependencies(packages):
    direct = {}
    # Lockfile entries without node_modules describe the root and local projects.
    for path, project in packages.items():
        if not isinstance(project, dict) or "node_modules" in PurePosixPath(path).parts:
            continue
        for field in DEPENDENCY_FIELDS:
            dependencies = project.get(field)
            if not isinstance(dependencies, dict):
                continue
            for name in dependencies:
                if not PACKAGE_NAME.fullmatch(name):
                    continue
                installed = installed_package(packages, path, name)
                if installed is not None:
                    direct.setdefault(installed, set()).add((path, name))
    return direct


def inventory(content):
    try:
        lock = json.loads(content)
    except (ValueError, RecursionError):
        return [], 1
    if (not isinstance(lock, dict) or lock.get("lockfileVersion") not in (2, 3)
            or not isinstance(lock.get("packages"), dict)):
        return [], 1

    packages = lock["packages"]
    direct = direct_dependencies(packages)
    lines = {}
    for number, line in enumerate(content.splitlines(), 1):
        match = re.match(JSON_KEY, line)
        if match and match[1] in packages:
            lines.setdefault(match[1], number)
    instances = []
    gaps = 0
    for path, entry in packages.items():
        match = NODE_PACKAGE.search(path)
        if not match:
            continue
        if (PurePosixPath(path).is_absolute() or ".." in PurePosixPath(path).parts
                or not isinstance(entry, dict) or entry.get("link") is True):
            gaps += 1
            continue
        version = entry.get("version")
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            gaps += 1
            continue
        name = entry.get("name", match[1])
        if not isinstance(name, str) or not PACKAGE_NAME.fullmatch(name):
            gaps += 1
            continue
        instances.append((path, name, version, lines.get(path, 1), direct.get(path, set())))
    return instances, gaps
