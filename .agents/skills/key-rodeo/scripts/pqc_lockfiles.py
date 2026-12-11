"""Read literal package versions from common non-npm lockfiles with the stdlib."""
from dataclasses import dataclass
import csv
import json
import re

from pqc_npm import DEPENDENCY_FIELDS, PACKAGE_NAME, VERSION


LOCKFILES = {"pnpm-lock.yaml", "yarn.lock", "poetry.lock", "uv.lock", "go.sum", "cargo.lock"}
COMPANIONS = {"yarn.lock": ("package.json",), "go.sum": ("go.mod",)}
PY_VERSION = re.compile(r"\d+(?:\.\d+){1,3}(?:(?:a|b|rc|\.post|\.dev)\d+)?(?:\+[0-9A-Za-z.-]+)?")
YAML_ENTRY = re.compile(r"""^([ ]*)('(?:[^']|'')*'|"(?:\\.|[^"])*"|[^:\s][^:]*?):(?:[ \t]+(.*)|[ \t]*)$""")
MODULE = re.compile(r"[A-Za-z0-9][A-Za-z0-9./_~+-]*")
TOML_STRING = re.compile(r"""^(name|version)\s*=\s*(['"])([A-Za-z0-9_.!+-]+)\2\s*(?:#.*)?$""")


@dataclass(frozen=True)
class Resolved:
    name: str
    version: str
    path: str
    line: int
    relationship: str = "unknown"


def unquote(value):
    if value.startswith("'") and value.endswith("'"):
        return value[1:-1].replace("''", "'")
    if value.startswith('"') and value.endswith('"'):
        try:
            return json.loads(value)
        except ValueError:
            return ""
    return re.split(r"[ \t]+#", value, maxsplit=1)[0].strip()


def npm_descriptor(name, revision):
    """Strip known pnpm peer suffixes and npm alias prefixes."""
    package = revision[4:] if revision.startswith("npm:") else f"{name}@{revision}"
    bare = package.split("(", 1)[0]
    actual, separator, version = bare.rpartition("@")
    if separator and PACKAGE_NAME.fullmatch(actual) and VERSION.fullmatch(version):
        return actual, version
    return None


def pnpm_inventory(content):
    # Recent pnpm can prepend a separate boot document. The last document is the project.
    start = 0
    lines = content.splitlines()
    for index, line in enumerate(lines):
        if re.fullmatch(r"---\s*(?:#.*)?", line):
            start = index + 1
    stack, packages, direct, gaps = [], {}, set(), 0
    version = ""
    has_roots = False
    package_section = False
    for number, raw in enumerate(lines[start:], start + 1):
        match = YAML_ENTRY.fullmatch(raw)
        if not match:
            continue
        indent, key, value = len(match[1]), unquote(match[2]), unquote(match[3] or "")
        while stack and stack[-1][0] >= indent:
            stack.pop()
        trail = [entry[1] for entry in stack]
        if not trail and key == "lockfileVersion":
            version = value
        if not trail and (key == "importers" or key in DEPENDENCY_FIELDS):
            has_roots = True
        if not trail and key == "packages":
            package_section = True
        if trail == ["packages"]:
            # v6 prefixes package keys with a slash; v9 uses package@version.
            bare = key.lstrip("/").split("(", 1)[0]
            name, _, resolved = bare.rpartition("@")
            candidate = npm_descriptor(name, resolved)
            if candidate:
                packages.setdefault(candidate, (number, bare))
            else:
                gaps += 1
        dependency = trail[2:] if trail[:1] == ["importers"] else trail
        if (len(dependency) == 2 and dependency[0] in DEPENDENCY_FIELDS and key == "version"):
            candidate = npm_descriptor(dependency[1], value)
            if candidate:
                direct.add(candidate)
            elif not value.startswith(("link:", "workspace:", "file:")):
                gaps += 1
        stack.append((indent, key))
    if version not in {"6.0", "9.0"}:
        return [], 1
    if not package_section and direct:
        return [], max(gaps, 1)
    return [Resolved(name, version, f"packages/{path}", line,
                     "direct" if (name, version) in direct else "transitive" if has_roots else "unknown")
            for (name, version), (line, path) in packages.items()], gaps


def yarn_inventory(content, manifest):
    direct = set()
    try:
        declared = json.loads(manifest) if manifest else {}
    except (ValueError, RecursionError):
        declared = {}
    if isinstance(declared, dict):
        for field in DEPENDENCY_FIELDS:
            dependencies = declared.get(field)
            if isinstance(dependencies, dict):
                direct.update(f"{name}@{value}" for name, value in dependencies.items()
                              if isinstance(value, str) and PACKAGE_NAME.fullmatch(name))

    # Collect explicit dependency edges instead of assuming every unmatched selector is transitive.
    blocks = []
    for number, line in enumerate(content.splitlines(), 1):
        if line and not line[0].isspace() and not line.startswith("#") and line.endswith(":"):
            blocks.append((number, line[:-1], []))
        elif blocks and line[:1].isspace():
            blocks[-1][2].append(line)
    if not blocks and "# yarn lockfile v1" not in content:
        return [], 1

    dependencies = set()
    for _, _, lines in blocks:
        active = False
        for line in lines:
            if re.match(r"^ {2}\S", line):
                active = bool(re.match(r"^ {2}(?:dependencies|optionalDependencies):", line))
            if active:
                item = re.match(r"""^ {4}("([^"]+)"|[^ :]+)(?::[ \t]*|[ \t]+)(.+)$""", line)
                if item:
                    dependencies.add(f"{item[2] or item[1]}@{unquote(item[3])}")

    packages, gaps = [], 0
    for number, key, lines in blocks:
        if key == "__metadata":
            continue
        try:
            selectors = next(csv.reader([key], skipinitialspace=True, strict=True))
        except csv.Error:
            gaps += 1
            continue
        selectors = [selector.replace("@npm:", "@", 1) for selector in selectors]
        version = next((unquote(value[1]) for line in lines
                        if (value := re.match(r"^ {2}version(?::[ \t]*|[ \t]+)(.+)$", line))), "")
        names = {selector.rpartition("@")[0] for selector in selectors}
        if len(names) != 1 or not VERSION.fullmatch(version):
            gaps += 1
            continue
        name = names.pop()
        if not PACKAGE_NAME.fullmatch(name) or any("@workspace:" in selector for selector in selectors):
            gaps += 1
            continue
        relationship = ("direct" if direct.intersection(selectors) else
                        "transitive" if dependencies.intersection(selectors) else "unknown")
        packages.append(Resolved(name, version, f"packages/{name}@{version}", number, relationship))
    return packages, gaps


def toml_inventory(content, cargo):
    """Read top-level named package tables; ignore nested metadata and URLs."""
    blocks = []
    in_package = False
    for number, raw in enumerate(content.splitlines(), 1):
        line = raw.strip()
        if line.startswith("["):
            in_package = bool(re.fullmatch(r"\[\[package\]\]\s*(?:#.*)?", line))
            if in_package:
                blocks.append((number, {}))
        elif in_package:
            match = TOML_STRING.fullmatch(line)
            if match:
                key, value = match[1], match[3]
                fields = blocks[-1][1]
                fields[key] = None if key in fields else value
    if not blocks:
        return [], 1
    packages, gaps = [], 0
    for line, fields in blocks:
        name, version = fields.get("name"), fields.get("version")
        if not name or not version or not (VERSION if cargo else PY_VERSION).fullmatch(version):
            gaps += 1
            continue
        if not cargo:
            name = re.sub(r"[-_.]+", "-", name).lower()
        packages.append(Resolved(name, version, f"package/{name}@{version}", line))
    return packages, gaps


def go_sum_inventory(content, manifest):
    # go.sum can retain checksums for versions that are not in the selected module graph.
    required, in_require, replaced = {}, False, set()
    for raw in manifest.splitlines():
        line, _, comment = raw.partition("//")
        line = line.strip()
        if line == "require (":
            in_require = True
            continue
        if line == ")":
            in_require = False
            continue
        if line.startswith("replace "):
            replaced.add(line.removeprefix("replace ").split()[0])
        if in_require or line.startswith("require "):
            fields = line.removeprefix("require ").split()
            if len(fields) == 2:
                required[tuple(fields)] = "transitive" if comment.strip() == "indirect" else "direct"
    # A replacement or workspace can change the selected version. Avoid inferring it from checksums.
    if re.search(r"(?m)^[ \t]*replace\s*\(", manifest):
        return [], 1
    if not required:
        return [], int(bool(content.strip()))
    packages, seen, malformed = [], set(), 0
    for number, line in enumerate(content.splitlines(), 1):
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 3 or not MODULE.fullmatch(fields[0]):
            malformed += 1
            continue
        name, version, _ = fields
        version = version.removesuffix("/go.mod")
        key = (name, version)
        if (key in required and key not in seen and name not in replaced
                and version.startswith("v") and VERSION.fullmatch(version[1:])):
            packages.append(Resolved(name, version, f"{name}@{version}", number, required[key]))
            seen.add(key)
    return packages, malformed + len(required.keys() - seen)


def inventory(filename, content, companions):
    if filename == "pnpm-lock.yaml":
        return pnpm_inventory(content)
    if filename == "yarn.lock":
        return yarn_inventory(content, companions.get("package.json", ""))
    if filename == "go.sum":
        return go_sum_inventory(content, companions.get("go.mod", ""))
    return toml_inventory(content, filename == "cargo.lock")
