#!/usr/bin/env python3
"""Inventory post-quantum migration evidence in a local directory."""
import argparse
import ast
import json
import os
import re
import stat
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from pqc_adapters import collect
from pqc_artifacts import (ARTIFACT_SUFFIXES, OPAQUE_SUFFIXES, PRIVATE_HEADER, ArtifactReader)
from pqc_common import (EXCLUDED, PROFILES, deduplicate, finding, line_identity, now, read_json,
                        report_lock, report_paths, trusted_executable, write_json)
from pqc_lockfiles import COMPANIONS, LOCKFILES, inventory as lock_inventory
from pqc_npm import inventory as npm_inventory
from pqc_tls_code import code_settings, configmap_legacy_tls

MAX_FILE = 2 * 1024 * 1024
CODE = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".go", ".java", ".kt",
        ".c", ".h", ".cc", ".cpp", ".hpp", ".cs", ".rs", ".php", ".rb", ".sh"}
CONFIG = {".conf", ".cnf", ".cfg", ".ini", ".yaml", ".yml", ".tf", ".tfvars", ".hcl",
          ".json", ".toml", ".xml", ".service"}
MANIFESTS = {"package.json", "package-lock.json", "requirements.txt", "pyproject.toml",
             "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "cargo.toml",
             "composer.json", "gemfile", "pipfile", "dockerfile", "containerfile", "docker-compose.yml",
             "docker-compose.yaml", "compose.yaml", "compose.yml"}
CONFIG_NAMES = {"sshd_config", "ssh_config", "caddyfile", "dockerfile", "containerfile",
                "apache2.conf", "httpd.conf", "openssl.cnf", "nginx.conf", "haproxy.cfg"}
SSH_GROUPS = re.compile(r"(?im)^[ \t]*KexAlgorithms\s+([^#\r\n]+)")
SSH_MARKERS = re.compile(r"(?im)^\s*(?:HostKey\b|HostKeyAlgorithms\b|PubkeyAcceptedAlgorithms\b|Port\s+\d+)")
TLS_VERSION = re.compile(
    r"(?im)^\s*[- ]*(?:ssl_protocols|sslprotocol|MinProtocol|ssl-min-ver|"
    r"(?:minimum[_-]?tls[_-]?version|tls_minimum_protocol_version)|"
    r"(?:min|minimum)[_-]?tls(?:[_-]?(?:version|protocol))?|tls_version|"
    r"protocols(?=\s+tls)|ssl\s+protocols)\s*[:= \t]+\s*([^\n#;{}]+)")
TLS_GROUPS = re.compile(
    r"(?im)^\s*[- ]*(?:ssl_ecdh_curve|SSLOpenSSLConfCmd\s+(?:Curves|Groups)|"
    r"ecdh_curves|tls[_-]?groups|ssl-default-bind-curves)\s*[:= \t]+\s*([^\n#;{}]+)")
TLS_TERMINATION = re.compile(
    r"(?im)^\s*(?:listen\s+[^;\n]*\bssl\b|ssl_certificate\s|SSLEngine\s+on\b|"
    r"bind\s+\S+\s+[^#\n]*\bssl\b|tls_context\s*:|tls_certificate_sds_secret_configs\s*:)")
PQC_TLS = re.compile(r"(?i)(?:X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM(?:768|1024))")
PQC_SSH = re.compile(r"(?:mlkem768x25519-sha256|mlkem768nistp256-sha256|"
                     r"mlkem1024nistp384-sha384|sntrup761x25519-sha512(?:@openssh\.com)?)")
CLASSICAL_SSH = re.compile(r"(?:curve25519-sha256(?:@libssh\.org)?|curve448-sha512|"
                           r"ecdh-sha2-nistp(?:256|384|521)|diffie-hellman-(?:group(?:14|15|16|17|18)-sha(?:256|512)|group-exchange-sha256))")
WEAK_SSH = re.compile(r"diffie-hellman-(?:group1|group14|group-exchange)-sha1")
PQC_SIGNATURE = re.compile(r"(?i)\b(?:ML[-_]?DSA[-_ ]?(?:44|65|87)|SLH[-_]?DSA[-\w]+)\b")
CODE_TOKENS = re.compile(r"""(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(?P<comment>\#|//|/\*)""")
PGP_PRIVATE_HEADER = re.compile(rb"(?m)^[ \t]*-----BEGIN PGP PRIVATE KEY BLOCK-----[ \t]*\r?$")
ADAPTER_SECRET = re.compile(rb"(?im)-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----|"
                            rb"^\s*kind\s*:\s*Secret(?:\s|$)|"
                            rb"""(?:^|[\s{,])["']?(?:password|passwd|client[_-]?secret|api[_-]?key|access[_-]?token|private[_-]?key)["']?\s*[:=]""")
CLASSICAL = {"RSA", "EC", "DSA", "DH", "X25519", "X448", "Ed25519", "Ed448"}
LEGACY_MANIFEST = {
    "go.mod": r"(?:golang\.org/x/crypto\s+v0\.[0-4]\.|github\.com/cloudflare/circl\s+v1\.[01]\.)",
    "cargo.toml": r'(?m)^\s*(?:openssl\s*=\s*(?:"|\{\s*version\s*=\s*")0\.[0-9](?:\.|\b)|'
                  r'(?:ring|rustls)\s*=\s*(?:"|\{\s*version\s*=\s*")0\.1[0-6](?:\.|\b))',
    "pom.xml": r"<artifactId>(?:bcprov-jdk15on|bcpkix-jdk15on|nimbus-jose-jwt)"
               r"</artifactId>\s*<version>(?:1\.[0-6]\d\b|[0-8]\.)",
    "build.gradle": r"\b(?:bcprov-jdk15on|bcpkix-jdk15on):1\.[0-6]\d\b",
    "build.gradle.kts": r"\b(?:bcprov-jdk15on|bcpkix-jdk15on):1\.[0-6]\d\b",
    "composer.json": r'"(?:firebase/php-jwt|phpseclib/phpseclib)"\s*:\s*"[~^]?[0-2]\.',
}


GATE_ACTION = re.compile(
    r"(?m)^[ \t]*(?:-\s+)?uses:[ \t]*['\"]?"
    r"altaidevorg/key-rodeo(?:/\.github/actions/pqc-gate)?@[^\s#'\"]+"
)
GATE_COMMAND = re.compile(
    r"(?m)^[ \t]*(?:(?:-\s+)?run:[ \t]*)?['\"]?"
    r"(?:\./key-rodeo\s+score|(?:python3?\s+)?(?:[^\s]+/)?pqc_score\.py)"
    r"[ \t]+[^#\n]*?(?<!\S)--gate(?=\s|['\"]|$)"
)
NPM_DECLARATION = re.compile(r"""["']([^"']+)["']\s*:\s*["']""")


def line_number(content, offset):
    return 1 + content.count("\n", 0, offset)


def code_lines(lines, suffix):
    comment_tokens = ({"#"} if suffix in {".py", ".rb", ".sh"} else {"#", "//", "/*"}
                      if suffix == ".php" else {"//", "/*"})
    in_block = False
    for line in lines:
        parts, start = [], 0
        while start < len(line):
            if in_block:
                close = line.find("*/", start)
                if close == -1:
                    break
                in_block, start = False, close + 2
            comment = next((token for token in CODE_TOKENS.finditer(line, start)
                            if token["comment"] in comment_tokens), None)
            if comment is None:
                parts.append(line[start:])
                break
            parts.append(line[start:comment.start()])
            if comment["comment"] != "/*":
                break
            in_block, start = True, comment.end()
        yield " ".join(parts)


def safe_adapter_input(path, data):
    sensitive = re.compile(r"(?i)(?:^|[-_.])(?:secret|secrets|credential|credentials|private)(?:[-_.]|$)")
    if any(sensitive.search(part) for part in path.parts) or ADAPTER_SECRET.search(data):
        return False
    return not (re.search(rb'"kty"\s*:', data) and re.search(rb'"(?:d|k|p|q|dp|dq|qi)"\s*:', data))


def available_files(target, output, coverage):
    def on_error(_):
        coverage["unreadable"] += 1

    for folder, dirs, files in os.walk(target, onerror=on_error):
        parent = Path(folder)
        eligible = [name for name in dirs if name not in EXCLUDED and parent / name != output]
        coverage["symlink_dirs"] += sum((parent / name).is_symlink() for name in eligible)
        dirs[:] = sorted(name for name in eligible if not (parent / name).is_symlink())
        for name in sorted(files):
            path = parent / name
            if path.is_symlink():
                if layer_for(path, path.relative_to(target).as_posix()):
                    coverage["symlink_files"] += 1
                continue
            yield path


def read_candidate(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None, "nonregular"
            if info.st_size > MAX_FILE:
                return None, "oversized"
            data = handle.read(MAX_FILE + 1)
        return (None, "oversized") if len(data) > MAX_FILE else (data, None)
    except OSError:
        return None, "unreadable"


def active_values(value):
    return re.findall(r"(?<![-!\w])[A-Za-z][\w.@-]*", value)


def tls_settings(lines, filename):
    scopes = [{"parent": None, "versions": [], "groups": [], "listeners": []}]
    current = 0
    nginx = filename == "nginx.conf" or any(
        re.match(r"^\s*(?:http|events|server|stream)\s*\{", line) for line in lines
    )
    for number, original in enumerate(lines, 1):
        line = original.split("#", 1)[0].strip()
        tokens = re.findall(r"""(?:[^{};'"]|"[^"]*"|'[^']*')+|[{};]""", line) if nginx else [line]
        for token in tokens:
            token = token.strip()
            if token == "{":
                scopes.append({"parent": current, "versions": [], "groups": [], "listeners": []})
                current = len(scopes) - 1
                continue
            if token == "}":
                parent = scopes[current]["parent"]
                if parent is not None:
                    current = parent
                continue
            scope = scopes[current]
            if re.match(r"(?i)^(?:ssl-default-bind-options|bind)\s", token):
                haproxy = re.search(r"(?i)\bssl-min-ver\s+(\S+)", token)
                if haproxy:
                    scope["versions"].append((number, haproxy[1]))
            if filename == "openssl.cnf":
                openssl_groups = re.match(r"(?i)^Groups\s*=\s*(.+)", token)
                if openssl_groups:
                    scope["groups"].append((number, openssl_groups[1]))
            if token == "ecdh_curves:" and any(
                re.match(r"^\s*(?:common_tls_context|tls_params):", prior) for prior in lines[:number - 1]
            ):
                indent = len(original) - len(original.lstrip())
                values = []
                for following in lines[number:]:
                    match = re.match(r"^(\s*)-\s+([^#]+)", following)
                    if not match or len(match[1]) < indent:
                        break
                    values.append(match[2])
                if values:
                    scope["groups"].append((number, " ".join(values)))
            for pattern, key in ((TLS_VERSION, "versions"), (TLS_GROUPS, "groups"),
                                 (TLS_TERMINATION, "listeners")):
                match = pattern.search(token)
                if match:
                    scope[key].append((number, match[1] if match.lastindex else ""))
    for index, scope in enumerate(scopes):
        if not any(scope[key] for key in ("versions", "groups", "listeners")):
            continue
        if not scope["listeners"] and any(
            item["listeners"] and item["parent"] == index for item in scopes[index + 1:]
        ):
            continue
        values = {}
        for key in ("versions", "groups"):
            ancestor = index
            while ancestor is not None and not scopes[ancestor][key]:
                ancestor = scopes[ancestor]["parent"]
            values[key] = scopes[ancestor][key] if ancestor is not None else []
        own = scope["listeners"] or scope["versions"] or scope["groups"]
        yield own[0][0], values["versions"], values["groups"]


def layer_for(path, rel):
    name, suffix = path.name.lower(), path.suffix.lower()
    if name in MANIFESTS or name in LOCKFILES or name.startswith(("requirements-", "dockerfile.")):
        return "dependency"
    if suffix in ARTIFACT_SUFFIXES:
        return "artifact"
    if suffix in CODE:
        return "code"
    if suffix in CONFIG or name in CONFIG_NAMES or any(
        part in {"sshd_config.d", "ssh_config.d"} for part in Path(rel).parts[:-1]
    ):
        return "config"
    return None


class LocalScan:
    def __init__(self, target, output, profile, snapshot, password):
        self.target, self.output, self.profile, self.snapshot = target, output, profile, snapshot
        self.artifacts = ArtifactReader(password, target)
        entries = read_json(Path(__file__).resolve().parents[1] / "resources/pqc-patterns.json")
        self.rules = {rule["rule_id"]: rule for rule in entries["rules"]}
        self.patterns = defaultdict(list)
        for rule in self.rules.values():
            if rule["pattern"] and rule.get("profile", profile) == profile:
                self.patterns[rule["layer"]].append((
                    rule["rule_id"], re.compile(rule["pattern"], re.I),
                    re.compile(rule["context"], re.I) if "context" in rule else None,
                    re.compile(rule["exclude"], re.I) if "exclude" in rule else None,
                ))
        self.findings, self.assets = [], []
        self.signals, self.coverage, self.files = set(), Counter(), {}
        self.verification_targets = []
        self.npm_declarations = {}
        self.npm_resolved = set()
        self.notes = []
        self.source_lines = []
        self.source_scopes = {}
        self.occurrences = Counter()

    def add(self, rule_id, file, line, algorithm=None, anchor=None):
        identity = anchor or line_identity(self.source_lines, line)
        if not anchor and line in self.source_scopes:
            identity = (self.source_scopes[line], identity)
        key = (file, rule_id, identity)
        self.occurrences[key] += 1
        hit = finding(self.rules[rule_id], self.profile, file, line, identity,
                      self.occurrences[key], algorithm=algorithm)
        hit["identity_context_missing"] = identity is None
        self.findings.append(hit)
        return hit

    def inspect_npm_lock(self, content, rel):
        instances, gaps = npm_inventory(content)
        if gaps:
            self.notes.append(f"{rel}: {gaps} npm lockfile or package entries could not be resolved.")
        rule = next((pattern for identity, pattern, _, _ in self.patterns["dependency"]
                     if identity == "legacy-crypto-dependency"), None)
        if rule is None:
            return
        for path, name, version, number, declarations in instances:
            if not rule.search(f"{json.dumps(name)}: {json.dumps(version)}"):
                continue
            hit = self.add("legacy-crypto-dependency", rel, number, anchor=(path, name, version))
            hit["dependency"] = {"name": name, "version": version, "path": path,
                                 "relationship": "direct" if declarations else "transitive"}
            for project, declared in declarations:
                manifest = (Path(rel).parent / project / "package.json").as_posix()
                self.npm_resolved.add((manifest, declared))

    def inspect_lockfile(self, filename, content, rel):
        companions = {}
        for name in COMPANIONS.get(filename, ()):
            raw, _ = read_candidate(self.target / Path(rel).parent / name)
            if raw is not None and b"\x00" not in raw:
                companions[name] = raw.decode("utf-8", "replace")
        instances, gaps = lock_inventory(filename, content, companions)
        if gaps:
            self.notes.append(f"{rel}: {gaps} lockfile or package entries could not be resolved.")
        rule = next((pattern for identity, pattern, _, _ in self.patterns["dependency"]
                     if identity == "legacy-crypto-dependency"), None)
        if rule is None:
            return
        for item in instances:
            if filename in {"poetry.lock", "uv.lock"}:
                matched = rule.search(f"{item.name}=={item.version}")
            elif filename in {"go.sum", "cargo.lock"}:
                manifest, value = ("go.mod", f"{item.name} {item.version}") if filename == "go.sum" else (
                    "cargo.toml", f'{item.name} = "{item.version}"')
                matched = re.search(LEGACY_MANIFEST[manifest], value, re.I)
            else:
                matched = rule.search(f"{json.dumps(item.name)}: {json.dumps(item.version)}")
            if matched:
                hit = self.add("legacy-crypto-dependency", rel, item.line,
                               anchor=(item.path, item.name, item.version))
                hit["dependency"] = {"name": item.name, "version": item.version, "path": item.path,
                                     "relationship": item.relationship}

    def inspect_text(self, content, rel, layer):
        filename = Path(rel).name.lower()
        suffix = Path(rel).suffix.lower()
        if filename == "package-lock.json":
            self.inspect_npm_lock(content, rel)
        elif filename in LOCKFILES:
            self.inspect_lockfile(filename, content, rel)
        ordinary = content.splitlines()
        lines = list(code_lines(ordinary, suffix)) if layer == "code" else ordinary
        self.source_lines = lines
        tree = None
        if suffix == ".py":
            try:
                tree = ast.parse(content)
            except (SyntaxError, ValueError, RecursionError):
                tree = None
            if tree:
                nodes = sorted((node for node in ast.walk(tree)
                                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))),
                               key=lambda node: (node.lineno, -node.end_lineno))
                for node in nodes:
                    scope = (*self.source_scopes.get(node.lineno, ()), node.name)
                    for number in range(node.lineno, node.end_lineno + 1):
                        self.source_scopes[number] = scope
        for number, groups in code_settings(content, suffix, tree):
            if groups is None:
                self.add("legacy-tls", rel, number)["layer"] = "code"
            else:
                self.inspect_kex(rel, number, groups, True, ssh=False, source_layer="code")
        if suffix in {".yaml", ".yml"}:
            for number in configmap_legacy_tls(lines):
                self.add("legacy-tls", rel, number)
        layers = {layer, "config"} if layer == "dependency" else {layer}
        for number, original in enumerate(lines, 1):
            if original.lstrip().startswith(("#", "//", "* ", "-- ", "<!--")):
                continue
            line = original.split("#", 1)[0] if "config" in layers else original
            for current in layers:
                for rule, pattern, context, exclude in self.patterns[current]:
                    if context and not context.search(line) or exclude and exclude.search(line):
                        continue
                    match = pattern.search(line)
                    if not match:
                        continue
                    if rule == "legacy-crypto-dependency" and (filename == "package-lock.json" or filename in LOCKFILES):
                        continue
                    hit = self.add(rule, rel, number)
                    if rule == "legacy-crypto-dependency" and filename == "package.json":
                        declaration = NPM_DECLARATION.match(match[0])
                        if declaration:
                            self.npm_declarations[hit["id"]] = (rel, declaration[1])
            signature_context = re.search(
                r"(?i)\b(?:sign\w*|verify\w*|signature\w*|keygen|generate\w*|algorithm|alg)\b", line)
            match = PQC_SIGNATURE.search(line) if layer in {"code", "config"} and signature_context else None
            if match:
                algorithm = match[0].upper()
                self.assets.append({"file": rel, "line": number, "asset_type": "algorithm",
                                    "algorithm": algorithm, "engine": "builtin-python"})
                if self.profile == "nist-8547" or algorithm in {"ML-DSA-87", "ML_DSA_87"}:
                    self.signals.add("signature-transition")
        if layer in {"config", "dependency"}:
            self.inspect_transport(content, lines, rel)
        pattern = LEGACY_MANIFEST.get(Path(rel).name.lower())
        if pattern:
            for match in re.finditer(pattern, content, re.I):
                position = line_number(content, match.start())
                if not lines[position - 1].lstrip().startswith(("#", "//", "<!--")):
                    self.add("legacy-crypto-dependency", rel, position)
        if rel.startswith(".github/workflows/") and suffix in {".yml", ".yaml"} and (
            GATE_ACTION.search(content) or GATE_COMMAND.search(content)
        ):
            self.signals.add("ci-gate-configured")

    def inspect_transport(self, content, lines, rel):
        filename = Path(rel).name.lower()
        for position, versions, groups in tls_settings(lines, filename):
            using_tls13 = any(re.search(r"(?i)(?:TLSv?1[._]3|TLS[_-]?V?1[_-]3)",
                                         " ".join(active_values(value))) for _, value in versions)
            selected_groups = [token for _, value in groups for token in active_values(value)]
            self.inspect_kex(rel, position, selected_groups, using_tls13, ssh=False)
            for number, value in versions:
                for token in active_values(value):
                    if re.fullmatch(r"(?:TLSv?1(?:[._][0-3])?|SSLv[23])", token, re.I):
                        self.assets.append({"file": rel, "line": number, "asset_type": "protocol",
                                            "algorithm": token, "engine": "builtin-python"})

        ssh_context = (filename in {"sshd_config", "ssh_config"} or
                       "ssh_config.d/" in rel or "sshd_config.d/" in rel or SSH_MARKERS.search(content)
                       and bool(SSH_GROUPS.search(content)))
        if not ssh_context:
            return
        self.assets.append({"file": rel, "line": 1, "asset_type": "protocol",
                            "algorithm": "SSH", "engine": "builtin-python"})
        segments = re.split(r"(?im)(?=^[ \t]*(?:Match|Host)\s+)", content)
        if re.search(r"(?im)^[ \t]*Include\s+", content):
            self.add("ssh-effective-config-unverified", rel, 1)
        offset = 0
        for segment in segments:
            match = SSH_GROUPS.search(segment)
            position = line_number(content, offset + match.start(1)) if match else 1
            offset += len(segment)
            if not match:
                if len(segments) == 1:
                    self.inspect_kex(rel, position, [], False, ssh=True)
                continue
            value = match[1].strip().strip('"')
            groups = [] if value.startswith("-") else [token.strip() for token in value.lstrip("+^").split(",")]
            self.inspect_kex(rel, position, groups, not value.startswith(("+", "^", "-")), ssh=True)

    def inspect_kex(self, rel, position, groups, explicit, ssh, source_layer="config"):
        selected = [token for token in groups if (PQC_SSH if ssh else PQC_TLS).fullmatch(token)]
        unknown_ssh = ssh and any(not (PQC_SSH.fullmatch(token) or CLASSICAL_SSH.fullmatch(token)
                                      or WEAK_SSH.fullmatch(token)) for token in groups)
        weak_ssh = ssh and any(WEAK_SSH.fullmatch(token) for token in groups)
        if unknown_ssh:
            self.add("ssh-invalid-kex", rel, position)
        if weak_ssh:
            self.add("ssh-weak-kex", rel, position)
        approved = bool(selected) if ssh else any(
            not token.casefold().startswith("mlkem") for token in selected)
        if self.profile == "cnsa2":
            approved = not ssh and bool(groups) and all(token.casefold() == "mlkem1024" for token in groups)
            if not approved and groups and not unknown_ssh:
                self.add("cnsa-kex-selection", rel, position)["layer"] = source_layer
        for algorithm in selected:
            self.assets.append({"file": rel, "line": position, "asset_type": "algorithm",
                                "algorithm": algorithm, "engine": "builtin-python"})
        if explicit and approved and not unknown_ssh and not weak_ssh:
            self.signals.add("pqc-kex-configured")
        elif not unknown_ssh and not (self.profile == "cnsa2" and groups and not approved) and not weak_ssh:
            self.add("ssh-missing-pqc-kex" if ssh else "tls-missing-1.3-hybrid", rel, position)["layer"] = source_layer
        self.verification_targets.append({"kind": "ssh" if ssh else "tls", "file": rel,
                                          "line": position, "groups": selected})

    def inspect_artifacts(self, data, suffix, rel, layer, marker):
        items, exposed = self.artifacts.inspect(data, suffix, inline_code=layer == "code")
        # A header in text with no parseable key remains an exposure candidate.
        raw_marker = marker and marker[1] not in {b"ENCRYPTED PRIVATE KEY", b"OPENSSH PRIVATE KEY"}
        if raw_marker:
            first_line = data.rfind(b"\n", 0, marker.start()) + 1
            raw_marker = not data[first_line:marker.start()].strip() and (
                b"Proc-Type: 4,ENCRYPTED" not in data[marker.end():marker.end() + 128])
        if exposed or raw_marker:
            line = 1 + data.count(b"\n", 0, marker.start()) if marker else 1
            self.add("private-key", rel, line)
        if not items and layer == "artifact" and not (exposed or raw_marker):
            self.add("opaque-keystore", rel, 1)
            self.coverage["unparsed_artifacts"] += 1
        for item in items:
            algorithm = item["algorithm"]
            position = item.get("line", 1)
            anchor = item.get("public_fingerprint") or (item["asset_type"], algorithm, position)
            self.assets.append(dict(item, file=rel, line=position, engine="builtin-artifact"))
            signature = (item["signature_algorithm"] or "").lower()
            if algorithm == "RSA" and item["bits"] and item["bits"] < 2048:
                self.add("artifact-short-rsa", rel, position, f"RSA-{item['bits']}", anchor)
            elif algorithm in CLASSICAL or re.search(r"rsa|ecdsa|ed25519|dsaWith", signature, re.I):
                self.add("classical-certificate", rel, position, algorithm, anchor)
            elif self.profile == "cnsa2" and re.match(r"(?:ML-DSA-(?:44|65)|SLH-DSA)", algorithm):
                self.add("classical-certificate", rel, position, algorithm, anchor)
            if item["expires_at"] and datetime.fromisoformat(
                item["expires_at"].replace("Z", "+00:00")
            ) < datetime.now(timezone.utc):
                self.add("certificate-expired", rel, position, algorithm, anchor)

    def scan(self):
        for path in available_files(self.target, self.output, self.coverage):
            self.source_lines = []
            self.source_scopes = {}
            rel = path.relative_to(self.target).as_posix()
            layer = layer_for(path, rel)
            suffix = path.suffix.lower()
            if suffix in OPAQUE_SUFFIXES or re.search(r"\.so(?:\.[0-9]+)+$", path.name):
                self.add("opaque-binary", rel, 1)
                continue
            data, reason = read_candidate(path)
            if reason:
                if layer:
                    self.coverage[reason] += 1
                continue
            marker = PRIVATE_HEADER.search(data)
            pgp_header = PGP_PRIVATE_HEADER.search(data)
            if pgp_header:
                self.add("private-key", rel, 1 + data.count(b"\n", 0, pgp_header.start()),
                         anchor="pgp-private-key")
            if layer == "artifact" or marker:
                self.inspect_artifacts(data, suffix, rel, layer, marker)
            if layer in {"code", "config", "dependency"} and b"\x00" not in data:
                self.coverage[layer] += 1
                self.inspect_text(data.decode("utf-8", "replace"), rel, layer)
            elif layer in {"code", "config", "dependency"}:
                self.coverage["unreadable"] += 1
            elif layer == "artifact":
                self.coverage[layer] += 1

            if self.snapshot and not marker and path.name.lower() not in LOCKFILES and (
                    layer in {"code", "config", "dependency"} and
                    b"\x00" not in data and not path.name.startswith(".") or layer == "artifact" and
                    b"-----BEGIN CERTIFICATE-----" in data and suffix in {".pem", ".crt", ".cer"}):
                if not safe_adapter_input(Path(rel), data):
                    self.coverage["adapter_inputs_withheld"] += 1
                    continue
                destination = self.snapshot / rel
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
                self.files[rel] = layer
        self.findings = [hit for hit in self.findings
                         if self.npm_declarations.get(hit["id"]) not in self.npm_resolved]


def scan(args):
    target, output = report_paths(args.target, args.output_dir)
    config = args.semgrep_config or os.environ.get("PQC_SHIELD_SEMGREP_CONFIG")
    if not config:
        installed = Path.home() / ".local/share/pqc-shield-tools/pqc-rules/rules"
        config = installed if installed.is_dir() else None
    config = Path(config).expanduser().resolve() if config else None
    if config and not config.exists():
        raise ValueError("Semgrep config must be a reviewed local file or directory.")
    if config and (config == target or target in config.parents):
        raise ValueError("Place trusted Semgrep rules outside the scanned directory.")
    password = os.environ.get(args.keystore_password_env, "") if args.keystore_password_env else ""
    with tempfile.TemporaryDirectory(prefix="pqc-shield-") as temporary, report_lock(output):
        scratch = Path(temporary).resolve()
        snapshot = None
        if args.engines != "builtin" and any(trusted_executable(name, target) for name in (
                    "qscan", "cryptoscan", "cbomkit-theia", "semgrep")):
            snapshot = scratch / "input"
            snapshot.mkdir()
        local = LocalScan(target, output, args.profile, snapshot, password)
        local.scan()
        engines = ["builtin-python"]
        if local.artifacts.openssl:
            engines.append("builtin-openssl")
        if local.artifacts.ssh:
            engines.append("builtin-ssh-keygen")
        if local.artifacts.keytool and local.coverage["artifact"]:
            engines.append("builtin-keytool-available")
        extra, assets, external, notes = collect(args.engines, args.profile, scratch,
            snapshot, local.files, local.rules, local.findings, config, target)
        if args.engines == "all" and notes:
            local.coverage["requested_adapter_gaps"] = len(notes)
        if not local.artifacts.openssl:
            notes.append("OpenSSL unavailable. Certificate and PEM/DER metadata coverage is limited.")
        if (target / ".git").exists() and output == target / ".pqc-shield":
            notes.append("Keep private .pqc-shield/ reports outside version control unless reviewed.")
        hits = deduplicate(local.findings + extra)
        counts = Counter(hit["identity_key"] for hit in hits)
        for hit in hits:
            hit["identity_ambiguous"] = counts[hit["identity_key"]] > 1 or hit.pop(
                "identity_context_missing", False)
        report = {
            "schema_version": "1.0", "scan_id": str(uuid4()), "scan_timestamp": now(),
            "target_dir": str(target), "profile": args.profile, "engines_used": engines + external,
            "coverage": dict(local.coverage), "notes": local.notes + notes, "signals": sorted(local.signals),
            "verification_targets": local.verification_targets,
            "findings": sorted(hits, key=lambda hit:
                               (hit["severity"], hit["file"], hit["line"], hit["rule_id"])),
            "assets": local.assets + assets,
        }
        previous = output / "findings.json"
        if previous.exists():
            prior = read_json(previous)
            if (prior.get("target_dir"), prior.get("profile")) != (str(target), args.profile):
                raise ValueError("Use a dedicated output directory for each target and profile.")
        write_json(previous, report)
    print(f"{len(report['findings'])} findings | {', '.join(report['engines_used'])}")
    print(f"Findings saved to {output / 'findings.json'}")
    for note in report["notes"]:
        print(f"Note: {note}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True)
    parser.add_argument("--profile", choices=PROFILES, default=PROFILES[0])
    parser.add_argument("--engines", choices=("auto", "builtin", "all"), default="auto")
    parser.add_argument("--output-dir", help="Dedicated report directory (default: TARGET/.pqc-shield).")
    parser.add_argument("--semgrep-config", help="Reviewed local Semgrep rules outside TARGET.")
    parser.add_argument("--keystore-password-env", metavar="NAME",
                        help="Optional existing environment variable for P12/PFX/JKS inspection.")
    args = parser.parse_args()
    try:
        scan(args)
    except (ValueError, OSError) as error:
        parser.exit(1, f"Scan failed: {error}\n")


if __name__ == "__main__":
    main()
