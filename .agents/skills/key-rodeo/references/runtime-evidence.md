# Review and record runtime evidence

After applying an approved change, rescan and score to get the current `scan_id` in `findings.json` and the IDs in `state.json` under `verification_targets`. Use the same target, report directory and profile throughout. Run the applicable checks against a controlled local fixture or authorized staging environment. A production migration needs evidence for the versions and topology actually deployed.

- **TLS:** Validate configuration on the real terminator build. Record the negotiated group and successful verification of the peer certificate chain and hostname. Observe SNI and the actual routes serving the affected clients. Use the [transport playbooks](remediation-playbooks.md).
- **SSH:** Check the client capability list, effective server configuration, negotiated KEX and authenticated host identity. Verify each relevant profile through the real bastion or provider. Keep `Include` and `Match` evaluation in the trusted deployment context. An effective configuration export can supply explicit settings for a local follow-up scan.
- **Application, dependency or artifact change:** Record the relevant passing test run, including sign/verify, serialized formats, trust chains, or compatibility with existing data. Use a reference to the reviewed output and the tested build.

Prepare a JSON receipt outside the scanned directory. Use the exact current target IDs, the negotiated group where a transport check applies, and the UTC time of the actual observation. For a `change` target, include `id`, `result`, `build` and `reference`. Supply all reviewed checks for this scan in the receipt.

```json
{
  "scan_id": "CURRENT_SCAN_ID",
  "observed_at": "UTC_TIMESTAMP_AFTER_CURRENT_SCAN",
  "environment": "staging",
  "checks": [
    {
      "id": "CURRENT_TLS_TARGET_ID",
      "result": "pass",
      "build": "deployed proxy image and crypto provider version",
      "reference": "reviewed staging test run identifier",
      "effective_config": true,
      "peer_authentication": true,
      "group": "X25519MLKEM768"
    }
  ]
}
```

Import the receipt with `pqc_score.py --target TARGET --output-dir OUTPUT --target-score 100 --evidence RECEIPT.json`. Use `result: "fail"` for a check that failed. Missing, stale or failing checks remain in `full_remediation_blockers.verification`. A new scan requires a receipt for its ID. Retain only a short build label and test reference. Keep credentials, keys and raw command output in the approved test environment.

The scorer validates the receipt structure, current scan identity, reported group and required success fields. The operator or agent still reviews that each receipt corresponds to a real test and to the intended environment.
