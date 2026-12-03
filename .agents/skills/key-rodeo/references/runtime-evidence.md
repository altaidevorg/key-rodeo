# Review and record runtime evidence

After applying an approved change, rescan and score to get the current `scan_id` in `findings.json` and the IDs in `state.json` under `verification_targets`. Use the same target, report directory and profile throughout. Run the applicable checks against a controlled local fixture or authorized staging environment. A production migration needs evidence for the versions and topology actually deployed.

- **TLS:** Validate configuration on the real terminator build. Record the negotiated group and successful verification of the peer certificate chain and hostname. Observe SNI and the actual routes serving the affected clients. Use the [transport playbooks](remediation-playbooks.md).
- **SSH:** Check the client capability list, effective server configuration, negotiated KEX and authenticated host identity. Verify each relevant profile through the real bastion or provider. Keep `Include` and `Match` evaluation in the trusted deployment context. An effective configuration export can supply explicit settings for a local follow-up scan.
- **Application, dependency or artifact change:** Record the relevant passing test run, including sign/verify, serialized formats, trust chains, or compatibility with existing data. Use a reference to the reviewed output and the tested build.

For TLS, the verifier uses OpenSSL 3.5 or newer and connects only to the address you provide. Use a DNS server name for SNI and hostname verification. Add `--ca-file` for a private trust store, and pass `--target-id` from `state.json` when there is more than one TLS target. Verify the effective settings independently for the same service and route before supplying `--effective-config-verified`. The flag records your confirmation based on that check. It can be left out to test the connection while keeping effective configuration pending.

```sh
python3 scripts/pqc_verify.py --target TARGET --output-dir OUTPUT \
  --connect approved-staging.example:443 --server-name approved-staging.example \
  --environment staging --build BUILD --reference REVIEWED_RUN \
  --effective-config-verified
python3 scripts/pqc_score.py --target TARGET --output-dir OUTPUT --evidence OUTPUT/receipt.json
python3 scripts/pqc_report.py --target TARGET --output-dir OUTPUT --markdown-out OUTPUT/comparison.md
```

A TLS check exits 0 when it passes, 2 when a check fails, and 3 when the peer and group were observed but the scan has no expected group to compare against. Each outcome is written to `receipt.json`. A pending observation remains a verification blocker until the expected group can be established and verified. If the config check failed, use `--effective-config-failed` to record that outcome without opening a connection. Review and import failures before rolling back an approved change. Rerunning the verifier replaces the check for its target and preserves the other checks on the same scan and environment. The receipt contains the observed group and check results, without the raw handshake or certificate output. The localhost pilot covers TLS key exchange while its disposable certificates use classical signatures.

For SSH, use `--kind ssh` with OpenSSH client and server tools, an authorized TCP address, an explicit trusted `known_hosts` file and the trusted config for that deployment. The client checks the pinned host key or CA and stops at authentication without providing user credentials or running a remote command. The verifier checks that the observed KEX is allowed by `sshd -T` and matches the scanned target. If the config has `Match` rules, supply the deployed connection profile via `--ssh-context`. Keep the exported config, its includes and host trust anchored to the same server build.

```sh
python3 scripts/pqc_verify.py --kind ssh --target TARGET --output-dir OUTPUT \
  --connect approved-staging.example:22 --ssh-user migration-test \
  --known-hosts /approved/known_hosts --sshd-config /approved/sshd_config \
  --environment staging --build BUILD --reference REVIEWED_RUN
```

For application, dependency and artifact changes, use `--kind change`. Pass a user-approved test command last. The verifier runs the named executable from a trusted PATH in the target directory without a shell. It records success, failure or timeout and discards the command's raw output. Keep the short build and reference labels free of secrets. Use `--target-id` to select a specific check when more than one target of the same kind is present.

```sh
python3 scripts/pqc_verify.py --kind change --target TARGET --output-dir OUTPUT \
  --environment local --build BUILD --reference REVIEWED_RUN --timeout 120 \
  --test-command python3 -B -m unittest discover -s tests
```

SSH and application checks exit 0 for a pass and 2 for an observed failure. Add separate checks for the same scan and evidence environment, then import the reviewed receipt. When using a separately reviewed test runner, prepare a receipt outside the scanned directory with the exact current target IDs, the negotiated group for transport checks and the UTC time of the observation. A change check includes `id`, `result`, `build` and `reference`.

```json
{
  "scan_id": "CURRENT_SCAN_ID",
  "observed_at": "UTC_TIMESTAMP_AFTER_CURRENT_SCAN",
  "environment": "staging",
  "checks": [
    {
      "id": "CURRENT_TLS_TARGET_ID",
      "result": "pass",
      "observed_at": "UTC_TIMESTAMP_OF_THIS_CHECK",
      "build": "deployed proxy image and crypto provider version",
      "reference": "reviewed staging test run identifier",
      "effective_config": true,
      "peer_authentication": true,
      "group": "X25519MLKEM768"
    }
  ]
}
```

Use `--evidence RECEIPT.json` with the scorer to replace the scan’s complete set of checks. Add a separate reviewed receipt with `--append-evidence RECEIPT.json` to retain checks for other targets. Both modes require the current scan ID. Append also requires the same environment as the saved checks.

A check can record its own `observed_at`. Older receipts use the receipt timestamp for checks without a separate timestamp. Appending an older observation for an already checked target rejects that receipt without changing state. Newer observations replace the result for that target. At equal timestamps a failure takes precedence over a success for that target. Other checks in the same receipt can still be added. Exact retries behave the same, and conflicting observations with the same outcome require a more precise observation time.

Use `result: "fail"` for a check that failed. Missing, stale, pending or failing checks remain in `full_remediation_blockers.verification`. A new scan requires a receipt for its ID. Retain only a short build label and test reference. Keep credentials, keys and raw command output in the approved test environment.

The scorer validates the receipt structure, current scan identity, reported group and required success fields. The operator or agent still reviews that each receipt corresponds to a real test and to the intended environment.
