# PQC migration playbooks

Use the matching section for one proposed change. Consult [current PQC recommendations](current-pqc-recommendations.md) for the latest verified standards and candidate products. Adapt names and mount paths to the real service. Run syntax checks against a staging copy, exercise the existing client matrix and retain the working config or image for rollback.

## Transport and authentication

### Nginx and Apache

Start with a documented Nginx build linked to OpenSSL 3.5 or newer. Keep an explicitly approved legacy listener separate when client requirements warrant it. Apply this fragment inside the canary TLS server block with existing certificate and key directives:

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768;
```

Run `nginx -V`, `nginx -t`, then verify a TLS 1.3 handshake on the approved canary. In Apache `mod_ssl`, use `SSLProtocol -all +TLSv1.3` and `SSLOpenSSLConfCmd Curves X25519MLKEM768` where supported. Run `apachectl configtest`. Roll back the affected listener to the previous configuration and validate it before reload. Authentication still follows the configured certificate chain. [NGINX PQC documentation](https://docs.nginx.com/app-delivery/aws/quickstart/pqc/) · [Apache mod_ssl](https://httpd.apache.org/docs/2.4/mod/mod_ssl.html)

### Envoy and HAProxy

With a compatible Envoy build, use these fields under the listener `DownstreamTlsContext.common_tls_context` alongside the existing certificate configuration:

```yaml
tls_params:
  tls_minimum_protocol_version: TLSv1_3
  tls_maximum_protocol_version: TLSv1_3
  ecdh_curves: [X25519MLKEM768]
```

Run `envoy --mode validate -c envoy.yaml` with the actual deployment binary. Test the upstream TLS context separately. For HAProxy built with compatible OpenSSL, the equivalent policy may be scoped to the canary’s bind line. These global directives cover all TLS binds, so use them only after reviewing each listener.

```haproxy
global
    ssl-default-bind-options ssl-min-ver TLSv1.3
    ssl-default-bind-curves X25519MLKEM768
```

Run `haproxy -vv` and `haproxy -c -f haproxy.cfg`. Revert the listener or configuration revision if client negotiation fails. [Envoy TLS](https://www.envoyproxy.io/docs/envoy/latest/intro/arch_overview/security/ssl) · [HAProxy configuration manual](https://www.haproxy.com/documentation/haproxy-configuration-manual/latest/)

### OpenSSH

Use a server version that implements `mlkem768x25519-sha256`. Inventory SSH clients, certificates, automated jobs and jump hosts. Distribute and verify each Ed25519 host fingerprint through the existing trust channel before switching clients, and migrate user keys separately. Keep the existing console and a working session available during rollout.

```sshconfig
HostKey /etc/ssh/ssh_host_ed25519_key
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com
```

Check the installed aliases with `ssh -Q kex` and use the server’s accepted spelling. Run `sshd -t -f /path/to/staged/sshd_config` and inspect `sshd -T` with relevant Match contexts. Confirm the negotiated KEX and expected host-key identity through representative canary clients. The example uses classical Ed25519 for client compatibility. Where all peers support it, stage `ssh-mldsa44-ed25519` hybrid authentication as a separate change and verify keys, CAs and agents. Preserve the previous listener configuration and pinned trust material for rollback. [OpenSSH release notes](https://www.openssh.com/releasenotes.html) · [RFC 10042](https://www.rfc-editor.org/rfc/rfc10042.html)

### Authorized canary handshake

For one explicitly approved staging hostname, use OpenSSL 3.5+ with its normal hostname and trust checks. Add the appropriate `-CAfile` when staging uses a private CA.

```bash
openssl s_client -connect "$STAGING_HOST:443" -servername "$STAGING_HOST" \
  -verify_hostname "$STAGING_HOST" -verify_return_error \
  -tls1_3 -groups X25519MLKEM768 -brief </dev/null
```

Record the negotiated group, version and certificate verification result. Test representative older client builds separately. Static presence of the group, runtime acceptance and successful peer negotiation are three distinct checks.

## Application cryptography

| Stack | Migration template | Verify and roll back |
|---|---|---|
| Go 1.24+ | Use `tls.Config{MinVersion: tls.VersionTLS13}` for the canary. Where an explicit group allowlist is required, use `CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}`. Check build flags and `GODEBUG` | Run `go test ./...` and confirm active TLS negotiation. Roll back the canary deployment if needed |
| Python | Audit `ssl.OPENSSL_VERSION` and the deployment runtime. For TLS use an `SSLContext` with `minimum_version = ssl.TLSVersion.TLSv1_3` and verify the backend’s groups. Use supported `cryptography` ML-KEM/ML-DSA APIs for app protocols that standardize them. Use `liboqs-python` only in compatibility evaluation unless its supported assurance meets the deployment’s requirements | Test serialized key/provider interoperability and configured handshake. Roll back to the previous provider and retain versioned verification paths |
| Node.js | Set `minVersion: 'TLSv1.3'` on the application-owned TLS listener. Verify `process.versions.openssl` and the deployed TLS terminator. Use a supported Node `crypto` KEM/signing API with a versioned protocol | Run the project’s Node tests, verify provider support on the deployed image and measure encoded token sizes |
| Java | Verify TLS capabilities of the actual JSSE provider or terminate TLS at the compatible edge. For application signing, pin a reviewed Bouncy Castle provider and verify `Signature.getInstance("ML-DSA-65", "BC")` or the policy-required parameter set in staging | Test provider registration, verifier compatibility, trust-store rollover and Maven/Gradle builds. Retain the old verifier only during an explicitly permitted transition |
| JWT / signed releases | Pilot JOSE RFC 9964 with `ML-DSA-65` in compatible signers and verifiers. Use issuer-bound algorithm allowlists and rotate verification keys before switching the signer. Evaluate RFC 10082 independently for CMS-signed releases | Measure JWT/header/cache/DB sizes. Exercise expired, wrong-key, wrong-algorithm and dual-trust cases. Roll back the signer and keep bounded verification of already issued artifacts |

[Go 1.24 release notes](https://go.dev/doc/go1.24) · [Python cryptography](https://cryptography.io/en/stable/hazmat/primitives/asymmetric/) · [liboqs-python](https://github.com/open-quantum-safe/liboqs-python) · [Node.js crypto](https://nodejs.org/api/crypto.html) · [Bouncy Castle Java](https://www.bouncycastle.org/documentation/documentation-java/)

### RSA key transport and historical credentials

1. Verify that a static TLS RSA cipher or equivalent transport was negotiated, and determine the exposure window, deployments, affected data stores and owners.
2. Identify still-valid API keys, long-lived tokens, TLS ticket secrets where relevant, and data keys or wrapped data keys carried through the affected transport.
3. Deploy compatible replacement controls, revoke or rotate exposed credentials, rewrap or re-encrypt affected data where appropriate, and record residual risk. Historic network captures retain the protection available at the time of transmission.
4. Validate old-session limits, credential revocation, service availability, new handshake results and business access to migrated data. Track incident ownership and follow-up dates.

## Contain an unupgradable backend

Apply the Nginx fragment below at an edge built against a compatible OpenSSL. Deploy the backend on a private network and require client certificate verification at its internal TLS endpoint or an isolated bridge. The public-facing hybrid TLS terminates at the edge. Verify the interior trust path and record residual risk for any approved legacy leg.

```nginx
server {
    listen 8443 ssl;
    server_name edge.example.invalid;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768;
    ssl_certificate /run/secrets/edge.crt;
    ssl_certificate_key /run/secrets/edge.key;
    location / {
        proxy_pass https://legacy-backend.example.internal:9443;
        proxy_ssl_server_name on;
        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate /run/secrets/internal-ca.crt;
        proxy_ssl_certificate /run/secrets/edge-client.crt;
        proxy_ssl_certificate_key /run/secrets/edge-client.key;
    }
}
```

- **Docker Compose:** attach the backend only to an `internal: true` network with no published ports. Attach the edge to ingress and the backend network. Mount secrets read-only and pin both image digests through the deployment's existing release mechanism.
- **Kubernetes:** use a private ClusterIP or sidecar loopback for the legacy service. Enforce default-deny ingress and egress through the cluster’s supported NetworkPolicy implementation. Allow only the edge workload to the backend port and narrowly allow DNS/monitoring as needed. Verify the application or bridge enforces mTLS and client identity. Use a canary and known-good deployment revisions.
- **Operations:** record network and identity enforcement, key custody, alerting, confirmed reachability, owner and replacement deadline in the POA&M. Test that the backend accepts only the intended peers. Roll back the edge revision while preserving backend isolation.

## Local CI gate

This job runs the built-in inventory and fails on new P0/P1 findings if provided a reviewed baseline, or on any current P0/P1 without a baseline. Where a baseline is needed, use a trusted, reviewed state file from outside the pull request and supply `--baseline /trusted/baseline.json`. Restrict report exposure. The example does not upload them.

```yaml
name: PQC regression gate
on: [pull_request]
permissions:
  contents: read
jobs:
  local-pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          persist-credentials: false
      - name: Scan and score
        run: |
          skill=.agents/skills/key-rodeo/scripts
          out="$RUNNER_TEMP/pqc-report"
          python3 "$skill/pqc_scan.py" --target . --engines builtin --output-dir "$out"
          python3 "$skill/pqc_score.py" --target . --output-dir "$out" --gate
```

For an enforced policy, source the workflow, scanner, rule files and baseline from a trusted revision or protected reusable workflow. Use an unprivileged job without repository secrets for scans of proposed code.
