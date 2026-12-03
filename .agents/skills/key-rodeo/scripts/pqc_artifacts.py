"""Collect public certificate and key metadata without emitting private bytes."""
import base64
import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from pqc_common import trusted_executable

PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----(?P<body>[\s\S]*?)-----END \1-----")
PRIVATE_HEADER = re.compile(rb"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----")
PUBLIC_SSH = re.compile(rb"(?m)^(?:ssh-(?:rsa|dss|ed25519|mldsa44-ed25519(?:@openssh\.com)?)"
                        rb"|ecdsa-sha2-\S+|sk-\S+) ")
ARTIFACT_SUFFIXES = {".pem", ".crt", ".cer", ".der", ".key", ".pub", ".p12", ".pfx", ".jks"}
OPAQUE_SUFFIXES = {".bin", ".elf", ".fw", ".rom", ".so", ".dll", ".dylib"}


def command(binary, args, data=None, password=None):
    if not binary:
        return b""
    env = {"PATH": os.defpath, "LC_ALL": "C", "OPENSSL_CONF": os.devnull}
    if password is not None:
        env["PQC_SHIELD_STORE_PASSWORD"] = password
    try:
        result = subprocess.run(
            [binary, *args], input=data, stdin=subprocess.DEVNULL if data is None else None,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=8, env=env,
        )
        return result.stdout if result.returncode == 0 else b""
    except (OSError, subprocess.TimeoutExpired):
        return b""


def parse_public(text):
    def field(pattern):
        match = re.search(pattern, text, re.I | re.M)
        return match.group(1) if match else ""

    name = field(r"Public Key Algorithm:\s*([A-Za-z0-9_.-]+)")
    names = {"rsaencryption": "RSA", "rsassa-pss": "RSA", "id-ecpublickey": "EC",
             "ed25519": "Ed25519", "ed448": "Ed448", "dsaencryption": "DSA",
             "x25519": "X25519", "x448": "X448", "dsa": "DSA", "dhkeyagreement": "DH"}
    algorithm = names.get(name.lower())
    if not algorithm:
        if re.search(r"(?im)^modulus:", text):
            algorithm = "RSA"
        else:
            match = re.search(r"\b(?:ED25519|ED448|X25519|X448|ML-(?:KEM|DSA)-\d+|SLH-DSA-[A-Z0-9-]+)\b",
                              name or text, re.I)
            if match:
                algorithm = names.get(match[0].lower(), match[0].upper())
            elif "ASN1 OID:" in text or re.search(r"(?im)^pub:", text):
                algorithm = "EC"
    bits = field(r"(?:Public-Key|Public Key):\s*\((\d+)\s*bit")
    size = int(bits) if bits else {"Ed25519": 256, "X25519": 256, "Ed448": 448, "X448": 448}.get(algorithm)
    signature = field(r"Signature Algorithm:\s*([A-Za-z0-9_.-]+)")
    expiry = field(r"^notAfter=(.+)$")
    try:
        expiry = datetime.strptime(expiry.strip(), "%b %d %H:%M:%S %Y GMT").replace(
            tzinfo=timezone.utc).isoformat().replace("+00:00", "Z") if expiry else None
    except ValueError:
        expiry = None
    return algorithm or "Unknown", size, signature or None, expiry


def asset(kind, algorithm, bits=None, fingerprint=None, signature_algorithm=None,
          expires_at=None):
    return {"asset_type": kind, "algorithm": algorithm, "bits": bits,
            "public_fingerprint": fingerprint, "signature_algorithm": signature_algorithm,
            "expires_at": expires_at}


class ArtifactReader:
    def __init__(self, password="", target=None):
        self.openssl = trusted_executable("openssl", target)
        self.ssh = trusted_executable("ssh-keygen", target)
        self.keytool = trusted_executable("keytool", target)
        self.password = password

    def certificate(self, data, encoding="PEM"):
        flags = ["x509", "-inform", encoding]
        text = command(self.openssl, flags + ["-noout", "-text", "-enddate"], data)
        if not text:
            return None
        algorithm, bits, signature, expiry = parse_public(text.decode(errors="replace"))
        der = command(self.openssl, flags + ["-outform", "DER"], data)
        return asset("certificate", algorithm, bits, sha256(der).hexdigest() if der else None,
                     signature, expiry)

    def key(self, data, encoding="PEM", private=False):
        flags = ["pkey", "-inform", encoding]
        flags += ["-passin", "pass:"] if private else ["-pubin"]
        public = command(self.openssl, flags + ["-pubout", "-outform", "DER"], data)
        if not public:
            return None
        text = command(self.openssl, ["pkey", "-pubin", "-inform", "DER", "-text", "-noout"],
                       public)
        algorithm, bits, _, _ = parse_public(text.decode(errors="replace"))
        return asset("private-key" if private else "public-key", algorithm, bits,
                     sha256(public).hexdigest())

    def ssh_key(self, data, private=False):
        if not self.ssh:
            return None
        with tempfile.TemporaryDirectory(prefix="pqc-key-") as scratch:
            path = Path(scratch) / "key"
            fd = os.open(path, os.O_CREAT | os.O_WRONLY | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            raw = command(self.ssh, ["-l", "-E", "sha256", "-f", str(path)])
        match = re.match(rb"(\d+) (SHA256:[A-Za-z0-9+/=]+) .*\(([A-Z0-9-]+)\)", raw)
        if not match:
            return None
        kind = {"ECDSA": "EC", "ED25519": "Ed25519"}.get(match[3].decode(), match[3].decode())
        return asset("private-key" if private else "public-key", kind, int(match[1]),
                     match[2].decode())

    def store(self, data, suffix):
        if suffix in {".p12", ".pfx"}:
            raw = command(self.openssl, ["pkcs12", "-nokeys", "-passin",
                                         "env:PQC_SHIELD_STORE_PASSWORD"], data, self.password)
        elif not self.keytool:
            return []
        else:
            with tempfile.TemporaryDirectory(prefix="pqc-store-") as scratch:
                path = Path(scratch) / "store.jks"
                path.write_bytes(data)
                raw = command(self.keytool, ["-list", "-rfc", "-keystore", str(path),
                                             "-storepass:env", "PQC_SHIELD_STORE_PASSWORD"],
                              password=self.password)
        return [parsed for block in PEM.finditer(raw) if block[1] == b"CERTIFICATE"
                for parsed in [self.certificate(block[0])] if parsed]

    def inspect(self, data, suffix, *, inline_code=False):
        items = []
        exposed = False
        if suffix in {".p12", ".pfx", ".jks"}:
            return self.store(data, suffix), False

        for block in PEM.finditer(data):
            label = block[1]
            if label in {b"CERTIFICATE", b"TRUSTED CERTIFICATE", b"X509 CERTIFICATE"}:
                item = self.certificate(block[0])
            elif label == b"OPENSSH PRIVATE KEY":
                encoded = block[0].splitlines()[1:-1]
                try:
                    decoded = base64.b64decode(b"".join(b" ".join(encoded).split()), validate=True)
                except ValueError:
                    decoded = b""
                exposed |= decoded.startswith(b"openssh-key-v1\x00\x00\x00\x00\x04none")
                item = self.ssh_key(block[0], private=True)
            elif label.endswith(b"PRIVATE KEY"):
                body = block["body"]
                if (inline_code and b"\n" not in body and b"\\n" in body and b"..." in body
                        and len(body.replace(b"\\n", b"").strip()) < 64):
                    # A short escaped example with an explicit ellipsis lacks a complete payload.
                    continue
                protected = b"ENCRYPTED" in label or b"Proc-Type: 4,ENCRYPTED" in block[0]
                exposed |= not protected
                item = None if protected else self.key(block[0], private=True)
            elif label.endswith(b"PUBLIC KEY"):
                item = self.key(block[0])
            else:
                item = None
            if item:
                item["line"] = 1 + data.count(b"\n", 0, block.start())
                items.append(item)

        if not items and data.startswith(b"0"):
            item = self.certificate(data, "DER") or self.key(data, "DER")
            if not item and suffix in ARTIFACT_SUFFIXES:
                item = self.key(data, "DER", private=True)
                exposed |= item is not None
            if item:
                items.append(item)
        if not items and PUBLIC_SSH.search(data):
            for line in data.splitlines():
                if PUBLIC_SSH.match(line):
                    item = self.ssh_key(line)
                    if item:
                        items.append(item)
        return items, exposed
