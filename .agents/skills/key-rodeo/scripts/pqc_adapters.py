"""Run optional installed engines on an isolated copy of eligible scan inputs."""
import json
import os
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict
from pathlib import Path
from urllib.parse import unquote, urlsplit

from pqc_common import finding, line_identity, stable_hash, trusted_executable

TOOL_ORDER = ("qscan", "cryptoscan", "cbomkit-theia", "semgrep")
MAX_REPORT = 16 * 1024 * 1024


def run_engine(name, executable, root, config, profile, scratch, target):
    workspace = scratch / name
    workspace.mkdir()
    commands = {
        "qscan": [str(root), "--format", "sarif"],
        "cryptoscan": ["scan", str(root), "--format", "sarif", "--output", "report.json"],
        "cbomkit-theia": ["dir", str(root), "--plugins", "certificates,opensslconf"],
        "semgrep": ["scan", str(root), "--config", str(config), "--sarif", "--metrics=off",
                    "--disable-version-check", "--no-git-ignore"],
    }
    if name == "qscan" and profile == "cnsa2":
        commands[name] += ["--mandate", "cnsa-2.0"]
    env = {
        "HOME": str(workspace), "XDG_CONFIG_HOME": str(workspace),
        "PATH": os.pathsep.join(p for p in os.get_exec_path() if Path(p).is_absolute()
                                 and target not in (Path(p).resolve(), *Path(p).resolve().parents)),
        "LC_ALL": "C", "NO_COLOR": "1", "SEMGREP_SEND_METRICS": "off",
        "GIT_CONFIG_NOSYSTEM": "1", "GOPROXY": "off", "GOSUMDB": "off",
        "DO_NOT_TRACK": "1",
    }
    try:
        with (workspace / "stdout").open("wb") as handle:
            result = subprocess.run([executable, *commands[name]], cwd=workspace, env=env,
                                    stdin=subprocess.DEVNULL, stdout=handle,
                                    stderr=subprocess.DEVNULL, timeout=90)
        path = workspace / ("report.json" if name == "cryptoscan" else "stdout")
        if result.returncode not in {0, 1} or not path.is_file():
            return None, f"{name}: command failed (exit {result.returncode})."
        if path.stat().st_size > MAX_REPORT:
            return None, f"{name}: report exceeded the normalization limit."
        payload = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            return None, f"{name}: unsupported report format."
        return payload, None
    except (ValueError, OSError, subprocess.TimeoutExpired):
        return None, f"{name}: unavailable, timed out, or returned unsupported JSON."


def external_path(uri, root, files):
    if not isinstance(uri, str):
        return None
    uri = urlsplit(uri)
    if uri.scheme not in {"", "file"} or uri.netloc:
        return None
    path = Path(unquote(uri.path))
    if path.is_absolute():
        try:
            path = path.relative_to(root)
        except ValueError:
            return None
    candidate = path.as_posix()
    if candidate.startswith(root.name + "/"):
        candidate = candidate[len(root.name) + 1:]
    return candidate if candidate in files else None


def external_rule(rule_id, text, profile):
    marked_safe = re.search(r"\b(?:pqc-safe|pqc-hybrid|quantum-safe)\b", text)
    marked_risky = re.search(r"shor-broken|quantum-vulnerable|classically-broken|legacy-only", text)
    if marked_safe and not marked_risky:
        return None
    label_map = (
        (r"\bmd5\b", "weak-md5"), (r"\bsha-?1\b", "weak-sha1"),
        (r"\b(?:rc4|3des|des|arcfour)\b", "weak-cipher"),
        (r"\b(?:rs256|ps256|es256)\b", "classical-jwt-signature"),
        (r"\b(?:rsa-oaep|rsa-key-transport|rsa-pkcs1-encrypt)\b", "rsa-transport-api"),
        (r"\brsa\b", "rsa-key-generation"),
        (r"\b(?:ecdsa|eddsa|ed25519|dsa)\b", "classical-signature"),
        (r"\b(?:ecdh|x25519|diffie-hellman)\b", "classical-key-agreement"),
    )
    for pattern, canonical in label_map:
        if re.search(pattern, rule_id + " " + text):
            return canonical
    if marked_risky:
        return "adapter-review"
    if profile == "cnsa2" and "profile-mismatch" in text:
        return "adapter-review"
    return None


def sarif_findings(payload, name, root, files, rules, profile, builtin):
    output = []
    lines = {}
    occurrences = defaultdict(dict)
    if payload.get("version") != "2.1.0" or not isinstance(payload.get("runs"), list):
        raise ValueError("Expected SARIF 2.1.0")
    if not payload["runs"]:
        raise ValueError("SARIF contains no runs")
    for run in payload["runs"]:
        if any(item.get("executionSuccessful") is False for item in run.get("invocations", [])):
            raise ValueError("Scanner reported unsuccessful execution")
        definitions = {rule.get("id"): rule for rule in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            rule_id = result.get("ruleId", "")
            rule_meta = definitions.get(rule_id, {})
            text = re.sub(r"[_/]", "-", " ".join(
                (str(rule_id), str(rule_meta.get("name", "")), str(rule_meta.get("properties", "")))
            ).lower())
            for result_location in (result.get("locations") or [])[:1]:
                location = result_location.get("physicalLocation", {})
                region = location.get("region", {})
                line = region.get("startLine", 1)
                path = external_path(location.get("artifactLocation", {}).get("uri"), root, files)
                if not path or not isinstance(line, int) or line < 1:
                    continue
                layer = files[path]
                canonical = external_rule(str(rule_id).lower(), text, profile)
                if not canonical:
                    continue
                matches = [hit for hit in builtin if hit["file"] == path and hit["line"] == line
                           and hit["rule_id"] == canonical]
                if matches:
                    for hit in matches:
                        if name not in hit["engines"]:
                            hit["engines"].append(name)
                    continue
                if canonical == "adapter-review" or layer != "code":
                    rule = {"rule_id": "adapter-review", "layer": layer, "severity": "P2",
                            "pqc_status": "unknown", "algorithm": "External crypto candidate",
                            "nsa_step": 1,
                            "cnsa2_replacement": "Confirm the external observation against the applicable CNSA profile.",
                            "nist_replacement": "Confirm the external observation and cryptographic use before migration.",
                            "compatibility_risk": "External classifications require contextual review."}
                else:
                    rule = rules[canonical]
                if path not in lines:
                    lines[path] = (root / path).read_text(encoding="utf-8", errors="replace").splitlines()
                identity = line_identity(lines[path], line)
                if identity is None:
                    continue
                if rule["rule_id"] == "adapter-review":
                    identity = (str(rule_id), identity)
                positions = occurrences[path, rule["rule_id"], identity]
                ordinal = positions.setdefault(line, len(positions) + 1)
                hit = finding(rule, profile, path, line, identity, ordinal, engine=name)
                hit["external_rule_ref"] = stable_hash(str(rule_id))[:12]
                output.append(hit)
    return output


def theia_assets(payload, root, files):
    if payload.get("bomFormat") != "CycloneDX" or not isinstance(payload.get("components", []), list):
        raise ValueError("Expected CycloneDX")
    candidates = []
    for component in payload.get("components", []):
        crypto = component.get("cryptoProperties", {})
        if crypto.get("assetType") not in {"protocol", "algorithm"}:
            continue
        name = component.get("name", "")
        if not isinstance(name, str) or not re.fullmatch(
            r"(?:TLS(?:v)?[0-9.]+|SSL(?:v)?[0-9.]+|TLS_[A-Z0-9_]+|(?:SHA|AES|RSA|ECDSA|ML[-_](?:KEM|DSA))[-_0-9A-Z]*)",
            name, re.I,
        ):
            continue
        for occurrence in component.get("evidence", {}).get("occurrences", []):
            path = external_path(occurrence.get("location"), root, files)
            if path:
                candidates.append({"file": path, "asset_type": crypto["assetType"], "algorithm": name,
                                   "engine": "cbomkit-theia"})
    return candidates


def collect(mode, profile, scratch, snapshot, files, rules, builtin, config, target):
    findings, assets, engines, notes = [], [], [], []
    if mode == "builtin":
        return findings, assets, engines, notes
    installed = {}
    for name in TOOL_ORDER:
        executable = trusted_executable(name, target)
        if not executable or (name == "semgrep" and not config):
            if mode == "all" or executable:
                notes.append(f"{name}: executable or local rules unavailable.")
        else:
            installed[name] = executable
    with ThreadPoolExecutor(max_workers=len(TOOL_ORDER)) as pool:
        queued = {name: pool.submit(run_engine, name, binary, snapshot, config, profile, scratch, target)
                  for name, binary in installed.items()}
        for name, future in queued.items():
            payload, error = future.result()
            if error:
                notes.append(error)
                continue
            try:
                if name == "cbomkit-theia":
                    assets.extend(theia_assets(payload, snapshot, files))
                else:
                    findings.extend(sarif_findings(payload, name, snapshot, files, rules, profile, builtin))
            except (ValueError, TypeError, AttributeError, KeyError):
                notes.append(f"{name}: unsupported output structure.")
                continue
            engines.append(name)
    return findings, assets, engines, notes
