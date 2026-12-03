# PQC standards and engineering limits

## Working profiles

| Decision | `nist-8547` | `cnsa2` |
|---|---|---|
| Intended use | General migration planning with NIST and Internet standards | Strict local screening preset for environments evaluating applicable NSA requirements |
| Key establishment | Start with TLS 1.3 `X25519MLKEM768` where clients support it. Use a standardized ML-KEM configuration at the protocol layer | Prefer ML-KEM-1024 in the approved deployment profile. The scanner sends configured hybrids and classical fallbacks to exception review |
| Signatures | Plan for ML-DSA or SLH-DSA. ML-DSA-65 is a practical planning candidate. ECDSA P-384 and Ed25519 are classical transition options | ML-DSA-87 for general signatures, including supported firmware/software uses. Follow applicable policy for stateful LMS/XMSS under SP 800-208 |
| Symmetric and hash | AES-256-GCM or ChaCha20-Poly1305. SHA-384/512 where the protocol permits selection | AES-256 and SHA-384/512 under the applicable approved suite and protocol mode |
| Schedule | NIST IR 8547 final places deprecation after 2030 and disallowance after 2035 for quantum-vulnerable public-key cryptography. It discusses earlier deadlines for prioritized U.S. federal systems | Use the product category, applicable CNSSP and program dates. Confirm exceptions and requirements with the authorizing authority |

FIPS 203 covers ML-KEM, FIPS 204 covers ML-DSA and FIPS 205 covers SLH-DSA. RFC 10024 specifies hybrid TLS 1.3 groups including `X25519MLKEM768`. A hybrid TLS key exchange improves session confidentiality against future decryption. Certificate authentication and code-signing trust require independent migration. NSA guidance defines specific authorized protocol exceptions, so validate the full approved protocol, product and policy outside the local score. [NIST IR 8547](https://csrc.nist.gov/pubs/ir/8547/final) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [SP 800-208](https://csrc.nist.gov/pubs/sp/800/208/final) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [NSA CNSA 2.0 FAQ, October 2026](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)

## NSA PP-26-4956 immediate actions mapped to this workflow

`nsa_step` is a workflow reference for prioritization. Use the advisory for the authoritative NSS guidance.

| Step | Evidence to retain |
|---|---|
| 1. Inventory | CBOM, deployment owner, provider/version, key custody and data or trust lifetime |
| 2. Transport | Effective TLS 1.3 profile, KEX and certificate, SSH negotiation and exposure by network segment |
| 3. Trust anchors | Root and intermediate CA distribution, rollover procedure, mixed-client behavior |
| 4. Identity and signing | PKI and JWT issuer inventory, release and boot verifiers, HSM support and revocation |
| 5. Updates | Vendor release, validated module where required, field update route and rollback evidence |
| 6. Legacy containment | Enforced isolation, monitoring, accountable owner, expiration and replacement milestone in POA&M |

[NSA Immediate Actions to Push Toward Post-Quantum](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)

## Wire and storage sizes

| Algorithm | Public key bytes | Signature or encapsulated ciphertext bytes |
|---|---:|---:|
| Ed25519 | 32 raw | 64 signature |
| RSA-2048 | Approximately 294 in common DER SPKI encoding | 256 signature |
| ML-KEM-768 | 1,184 | 1,088 ciphertext |
| ML-KEM-1024 | 1,568 | 1,568 ciphertext |
| ML-DSA-65 | 1,952 | 3,309 signature |
| ML-DSA-87 | 2,592 | 4,627 signature |
| SLH-DSA | 32–64 | 7,856–49,856 signature |

Base64url expands an ML-DSA-65 signature to 4,412 characters and an ML-DSA-87 signature to 6,170 characters before adding the JOSE header and payload. Measure individual and aggregate request limits through the proxy, load balancer, CDN, server and client. Common 8 KiB field limits vary by product and configuration, and browser cookies may have smaller budgets. Verify binary and encoded storage against limits such as `VARCHAR(512)` and `VARCHAR(2048)` and test queue payloads, cache limits and logging redaction.

The `X25519MLKEM768` TLS shares carry 1,216 client bytes and 1,120 server bytes before TLS framing. Test constrained 1,280–1,500-byte paths and the actual VPN/tunnel overhead. Include fragmented or multi-record ClientHello handling, DNS UDP fall-back and QUIC handshake behavior. Measure middlebox tolerance, handshake error rate, P95 latency, memory and CPU with and without session resumption. [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)
