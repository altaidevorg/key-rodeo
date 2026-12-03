#!/usr/bin/env python3
"""Run the Key Rodeo migration against a disposable loopback Nginx service."""
import argparse
from contextlib import contextmanager
import errno
import json
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
SERVER = "key-rodeo.test"
HYBRID = "X25519MLKEM768"
ARTIFACTS = ("cbom.json", "state.json", "receipt.json", "comparison.md")


def run(*command, expected=0):
    result = subprocess.run(command, stdin=subprocess.DEVNULL, text=True, capture_output=True,
                            errors="replace", timeout=30, check=False)
    if result.returncode != expected:
        raise ValueError(f"{Path(command[0]).name} exited {result.returncode}: "
                         f"{result.stderr.strip() or result.stdout.strip()}")
    return result.stdout


def make_certificates(openssl, work):
    ca = work / "ca.pem"
    ca_key = work / "ca.key"
    key = work / "server.key"
    csr = work / "server.csr"
    cert = work / "server.pem"
    run(openssl, "req", "-x509", "-newkey", "rsa:2048", "-noenc", "-days", "1",
        "-subj", "/CN=Key Rodeo Pilot CA", "-addext", "basicConstraints=critical,CA:TRUE",
        "-keyout", str(ca_key), "-out", str(ca))
    run(openssl, "req", "-new", "-newkey", "rsa:2048", "-noenc", "-subj", f"/CN={SERVER}",
        "-addext", f"subjectAltName=DNS:{SERVER}", "-keyout", str(key), "-out", str(csr))
    run(openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca), "-CAkey", str(ca_key),
        "-CAcreateserial", "-days", "1", "-copy_extensions", "copy", "-out", str(cert))
    return ca


def configuration(config, port, modern):
    protocol = "TLSv1.3" if modern else "TLSv1.2"
    selection = f"ssl_ecdh_curve {HYBRID};" if modern else "ssl_ciphers AES128-GCM-SHA256;"
    config.write_text(f"""daemon off;
master_process off;
pid nginx.pid;
error_log stderr;
events {{}}
http {{
    access_log off;
    client_body_temp_path client_temp;
    proxy_temp_path proxy_temp;
    fastcgi_temp_path fastcgi_temp;
    uwsgi_temp_path uwsgi_temp;
    scgi_temp_path scgi_temp;
    server {{
        listen 127.0.0.1:{port} ssl;
        server_name {SERVER};
        ssl_protocols {protocol};
        {selection}
        ssl_certificate ../server.pem;
        ssl_certificate_key ../server.key;
        location / {{ return 204; }}
    }}
}}
""", encoding="utf-8")


def ready(service, pid_file):
    for _ in range(100):
        if service.poll() is not None:
            return False
        try:
            if pid_file.read_text(encoding="utf-8").strip() == str(service.pid):
                return True
        except FileNotFoundError:
            pass
        time.sleep(0.05)
    return False


def port_conflict(error):
    return "bind()" in error and "in use" in error


@contextmanager
def server(nginx, work, config, modern, preferred_port=0):
    command = [nginx, "-e", "stderr", "-p", str(work), "-c", str(config)]
    for attempt in range(3):
        with socket.socket() as reservation:
            try:
                reservation.bind(("127.0.0.1", preferred_port if attempt == 0 else 0))
            except OSError as error:
                if error.errno != errno.EADDRINUSE:
                    raise
                continue
            port = reservation.getsockname()[1]
            configuration(config, port, modern)
        try:
            run(*command, "-t")
        except ValueError as error:
            if port_conflict(str(error)):
                continue
            raise
        with (work / "nginx-runtime.log").open("w+", encoding="utf-8") as logs:
            with subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=logs, stderr=logs) as service:
                try:
                    if ready(service, work / "nginx.pid"):
                        yield port
                        return
                    logs.seek(0)
                    error = logs.read().strip()
                    if not port_conflict(error):
                        raise ValueError(f"Pilot Nginx did not start: {error or 'no PID file'}")
                finally:
                    if service.poll() is None:
                        service.terminate()
                        try:
                            service.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            service.kill()
    raise ValueError("Pilot Nginx could not bind to a loopback port after three attempts.")


def artifact(path):
    return json.loads(path.read_text(encoding="utf-8"))


def pilot(work, openssl, nginx, save_to):
    target, reports = work / "fixture", work / "reports"
    target.mkdir()
    config = target / "nginx.conf"
    ca = make_certificates(openssl, work)
    shared = ("--target", str(target), "--output-dir", str(reports))

    def rodeo(command, *args, expected=0):
        return run(sys.executable, "-B", str(ROOT / "key-rodeo"), command, *shared, *args, expected=expected)

    with server(nginx, work, config, modern=False) as baseline_port:
        run(openssl, "s_client", "-brief", "-nocommands", "-tls1_2", "-cipher", "AES128-GCM-SHA256",
            "-connect", f"127.0.0.1:{baseline_port}", "-servername", SERVER, "-verify_hostname", SERVER, "-verify_return_error",
            "-CAfile", str(ca))
        rodeo("scan", "--engines", "builtin")
        rodeo("score", "--target-score", "100")
        print("Before: observed TLS 1.2 with static RSA key exchange.")

    with server(nginx, work, config, modern=True, preferred_port=baseline_port) as modern_port:
        address = f"127.0.0.1:{modern_port}"
        rodeo("scan", "--engines", "builtin")
        rodeo("score")
        build_info = subprocess.run([nginx, "-V"], capture_output=True, text=True, timeout=5, check=True)
        build = build_info.stderr.splitlines()[0] + " · " + run(openssl, "version").split(" (")[0].strip()
        options = ("--connect", address, "--ca-file", str(ca), "--environment", "synthetic",
                   "--effective-config-verified", "--build", build)
        rodeo("verify", *options, "--server-name", "wrong.key-rodeo.test",
              "--reference", "Pilot negative hostname check", expected=2)
        failed = artifact(reports / "receipt.json")["checks"][0]
        if failed["result"] != "fail" or failed["peer_authentication"]:
            raise ValueError("The verifier accepted an incorrect hostname.")
        rodeo("score", "--evidence", str(reports / "receipt.json"))
        failed_state = artifact(reports / "state.json")
        if not failed_state["full_remediation_blockers"]["verification"] or failed_state["stop_reason"] == "target-reached":
            raise ValueError("The scorer cleared failed runtime evidence.")
        print("Negative control: hostname mismatch was recorded and blocked closure.")

        print(rodeo("verify", *options, "--server-name", SERVER,
                    "--reference", "Pilot Nginx config test and observed TLS handshake"), end="")
        rodeo("score", "--append-evidence", str(reports / "receipt.json"))
        state = artifact(reports / "state.json")
        checks = list(state["runtime_evidence"]["checks"].values())
        if (len(checks) != 1 or not checks[0]["passed"] or checks[0]["group"].casefold() != HYBRID.casefold()
                or state["stop_reason"] != "target-reached"):
            raise ValueError("The TLS pilot did not close with authenticated hybrid evidence.")
    print("Pilot scope: TLS key exchange. The disposable CA and server certificate use classical signatures.")
    print(rodeo("report", "--markdown-out", str(reports / "comparison.md")), end="")
    if save_to:
        save_to.mkdir(parents=True, exist_ok=True)
        for name in ARTIFACTS:
            shutil.copyfile(reports / name, save_to / name)
        print(f"Pilot artifacts: {save_to}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save-to", type=Path, help="Export synthetic reports to this directory.")
    args = parser.parse_args()
    openssl = shutil.which("openssl")
    nginx = shutil.which("nginx")
    if not openssl or not nginx:
        parser.error("Put OpenSSL 3.5+ and a compatible Nginx build on PATH.")
    try:
        with tempfile.TemporaryDirectory(prefix="key-rodeo-tls-") as directory:
            pilot(Path(directory).resolve(), openssl, nginx, args.save_to)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"TLS pilot failed: {error}\n")


if __name__ == "__main__":
    main()
