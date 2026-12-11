#!/usr/bin/env python3
"""Run Key Rodeo's local scanner, scorer, and bundled migration demo."""
import argparse
import json
import os
from pathlib import Path
import shutil
import site
import subprocess
import sys
import tempfile

__version__ = "0.3.1"


def runtime_root():
    checkout = Path(__file__).resolve().parent
    if (checkout / ".agents/skills/key-rodeo/scripts/pqc_scan.py").is_file():
        return checkout
    for prefix in filter(None, (sys.prefix, site.USER_BASE)):
        candidate = Path(prefix) / "share/key-rodeo"
        if (candidate / ".agents/skills/key-rodeo/scripts/pqc_scan.py").is_file():
            return candidate
    raise RuntimeError("Key Rodeo runtime files are missing. Reinstall the package.")


COMMANDS = {"scan": "pqc_scan.py", "score": "pqc_score.py",
            "verify": "pqc_verify.py", "report": "pqc_report.py"}
SCRIPTS_DIR = Path(".agents/skills/key-rodeo/scripts")
FIXTURE_DIR = Path("tests/fixtures/legacy-demo-app")


def demo(root):
    with tempfile.TemporaryDirectory(prefix="key-rodeo-demo-") as directory:
        work = Path(directory)
        target, reports = work / "fixture", work / "reports"
        shutil.copytree(root / FIXTURE_DIR, target)
        arguments = ["--target", str(target), "--output-dir", str(reports)]

        print("Key Rodeo | synthetic TLS and SSH migration", flush=True)
        for label in ("Baseline", "After configuration changes"):
            subprocess.run([sys.executable, "-B", str(root / SCRIPTS_DIR / COMMANDS["scan"]), *arguments,
                            "--engines", "builtin"], check=True, stdout=subprocess.DEVNULL)
            subprocess.run([sys.executable, "-B", str(root / SCRIPTS_DIR / COMMANDS["score"]), *arguments],
                           check=True, stdout=subprocess.DEVNULL)
            state = json.loads((reports / "state.json").read_text(encoding="utf-8"))
            latest = state["score_history"][-1]
            blockers = state["full_remediation_blockers"]
            print(f"  {label:<29} {latest['score']:>3}/100"
                  f"  |  {sum(blockers['findings'].values())} findings remaining"
                  f"  |  {len(blockers['verification'])} runtime checks pending")
            if label == "Baseline":
                (target / "nginx.conf").write_text(
                    "events {}\nhttp {\n    server {\n        listen 443 ssl;\n"
                    "        ssl_protocols TLSv1.3;\n"
                    "        ssl_ecdh_curve X25519MLKEM768;\n"
                    "        ssl_certificate certs/demo.crt;\n"
                    "        ssl_certificate_key certs/demo.key;\n"
                    "        location / { return 204; }\n    }\n}\n", encoding="utf-8")
                (target / "sshd_config").write_text(
                    "Port 2222\nHostKey /etc/ssh/ssh_host_ed25519_key\n"
                    "KexAlgorithms mlkem768x25519-sha256\nPasswordAuthentication no\n",
                    encoding="utf-8")
        print(f"  Score change: {latest['delta']:+d}  |  Loop: {state['stop_reason']}")
        print("\nThe demo modifies a disposable copy and runs only local static checks.")
        print("Application and dependency findings remain visible, along with runtime checks.")
    return 0


def main():
    if len(sys.argv) > 1 and sys.argv[1] in COMMANDS:
        script = runtime_root() / SCRIPTS_DIR / COMMANDS[sys.argv[1]]
        os.execv(sys.executable, [sys.executable, "-B", str(script), *sys.argv[2:]])
    if len(sys.argv) > 1 and sys.argv[1] == "tls-pilot":
        pilot = runtime_root() / "examples/tls-pilot/run.py"
        os.execv(sys.executable, [sys.executable, "-B", str(pilot), *sys.argv[2:]])
    parser = argparse.ArgumentParser(
        prog="key-rodeo", description="Inventory legacy cryptography and verify migration progress.",
        epilog="Run key-rodeo COMMAND --help for command options.")
    parser.add_argument("command", nargs="?", choices=(*COMMANDS, "demo", "tls-pilot"))
    parser.add_argument("--version", action="version", version=f"Key Rodeo {__version__}")
    args = parser.parse_args()
    if args.command == "demo":
        return demo(runtime_root())
    parser.print_help()
    return 0


def cli():
    try:
        return main()
    except subprocess.CalledProcessError as error:
        return error.returncode
    except RuntimeError as error:
        print(f"Key Rodeo: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(cli())
