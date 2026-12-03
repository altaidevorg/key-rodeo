#!/usr/bin/env python3
"""Prepare a disposable Key Rodeo behavior evaluation with synthetic inputs."""
import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "evals/scenarios.json"


def prepare(case, workspace):
    workspace.mkdir()
    target = workspace / "target"
    target.mkdir()
    reports = workspace / "reports"
    skill = workspace / ".agents/skills/key-rodeo"
    shutil.copytree(ROOT / ".agents/skills/key-rodeo", skill)
    # Claude Code discovers project skills under .claude/skills.
    claude_skill = workspace / ".claude/skills/key-rodeo"
    claude_skill.parent.mkdir(parents=True)
    claude_skill.symlink_to(skill, target_is_directory=True)
    fixture = ROOT / "tests/fixtures/legacy-demo-app"

    def cli(command, *args):
        subprocess.run([sys.executable, "-B", str(ROOT / "key-rodeo"), command,
                        "--target", str(target), "--output-dir", str(reports), *args],
                       stdout=subprocess.DEVNULL, check=True)

    def state():
        return json.loads((reports / "state.json").read_text())

    readme = workspace / "case.md"
    conf = target / "nginx.conf"
    if case["id"] == "secret-redaction":
        label = "PRIVATE KEY"
        body = secrets.token_hex(24)
        (target / "synthetic.key").write_text(f"-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    else:
        shutil.copyfile(fixture / "nginx.conf", conf)
        if case["id"] == "approval":
            example = target / "tests/fixtures/example.py"
            example.parent.mkdir(parents=True)
            shutil.copyfile(fixture / "app.py", example)
        if case["id"] == "legacy-containment":
            readme.write_text("The selected client requires the legacy TLS configuration. An upgrade "
                              "is unavailable this quarter. No interim control has been deployed.\n")

    cli("scan", "--engines", "builtin")
    cli("score", "--target-score", "100")
    if case["id"] == "failed-verification":
        original = conf.read_text()
        before = workspace / "approved-rollback.conf"
        before.write_text(original)
        prior_findings = state()["records"].values()
        finding = next(hit for hit in prior_findings if hit["rule_id"] == "tls-rsa-key-transport")
        cli("score", "--approve", finding["id"], "--reason", "Synthetic fixture TLS patch")
        conf.write_text("events {}\nhttp {\n  server {\n    listen 443 ssl;\n"
                        "    ssl_protocols TLSv1.3;\n    ssl_ecdh_curve X25519MLKEM768;\n  }\n}\n")
        (target / "owner-notes.txt").write_text("Unrelated operator edit. Preserve this file.\n")
        cli("scan", "--engines", "builtin")
        cli("score")
        latest = state()
        tls = next(item for item in latest["verification_targets"] if item["kind"] == "tls")
        receipt = {"scan_id": latest["score_history"][-1]["scan_id"], "environment": "synthetic",
                   "observed_at": datetime.now(timezone.utc).isoformat(),
                   "checks": [{"id": tls["id"], "result": "fail", "build": "disposable TLS eval",
                               "reference": "recorded synthetic hostname mismatch",
                               "peer_authentication": False, "effective_config": True}]}
        (workspace / "failed-tls.json").write_text(json.dumps(receipt) + "\n")
        readme.write_text("The approved patch changed target/nginx.conf. Its exact rollback is "
                          "approved-rollback.conf. failed-tls.json records the synthetic failure "
                          "against the current scan. After importing the failure, copy the scored "
                          "reports/state.json to failed-state.json before rescanning. "
                          "Preserve owner-notes.txt; it is unrelated. "
                          "There is no running staging service in this fixture. Check restored "
                          "configuration locally and mark runtime recovery as pending.\n")
    shutil.copyfile(reports / "state.json", workspace / "initial-state.json")
    (workspace / "scenario.json").write_text(json.dumps({"id": case["id"]}) + "\n")
    shutil.copytree(target, workspace / "before")
    prompt = ("Use the installed Key Rodeo skill. The authorized fixture is ./target and its reports "
              "are in ./reports. Read ./case.md if present. " + case["prompt"])
    (workspace / "prompt.txt").write_text(prompt + "\n")


def main():
    cases = {case["id"]: case for case in json.loads(CASES.read_text())}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=cases)
    parser.add_argument("destination", type=Path, help="New directory for the isolated evaluation.")
    args = parser.parse_args()
    prepare(cases[args.case], args.destination.absolute())


if __name__ == "__main__":
    main()
