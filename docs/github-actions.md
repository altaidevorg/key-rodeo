# Run Key Rodeo in GitHub Actions

The composite action scans a checkout and writes a Markdown comparison to the job summary. With a reviewed baseline, the gate fails on new P0 or P1 findings. Findings with ambiguous identities still require review. The baseline also supplies the before column in the comparison. The job keeps its gate result even when it exports reports.

The runner needs Bash and Python 3.10 or newer. Replace `KEY_RODEO_COMMIT_SHA` with the SHA of a reviewed Key Rodeo commit.

```yaml
permissions:
  contents: read

steps:
  - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
    with:
      persist-credentials: false
  - uses: altaidevorg/key-rodeo@KEY_RODEO_COMMIT_SHA
    id: pqc
    with:
      target: .
      upload-artifacts: "true"
```

Omit `upload-artifacts` to keep SARIF, CBOM, POA&M and comparison files on the runner. Review where you want to distribute these reports because they identify source locations and cryptographic assets. Set `artifact-name` to a distinct value for each scan in a matrix job.

Existing workflows can keep using `altaidevorg/key-rodeo/.github/actions/pqc-gate`
with the same inputs and outputs.

## Compare with a baseline from a trusted ref

Generate a baseline with the same Key Rodeo version, scan scope and profile. Scan a separately checked-out trusted ref, such as the pull request’s base commit, and retain its `state.json` outside both checkouts. Use a separate directory for each checkout so the head scan cannot include baseline source by accident.

```sh
./key-rodeo scan --target "$BASE_CHECKOUT" --output-dir "$BASE_REPORTS" --engines builtin
./key-rodeo score --target "$BASE_CHECKOUT" --output-dir "$BASE_REPORTS"
```

Pass the path to `$BASE_REPORTS/state.json` as the action’s `baseline` input. Use a baseline produced by trusted workflow steps or retrieved from a trusted workflow run. The same comparison is available locally with `./key-rodeo report --baseline /path/to/state.json` and the current scan’s `--target` and `--output-dir`.

## Optional Code Scanning upload

The SARIF paths are relative to the scan target. Scan the checkout root for Code Scanning, and use the same checkout when uploading. Add `security-events: write` in a trusted workflow with Code Scanning enabled. A separate upload step can run after the gate reports new findings.

```yaml
- name: Upload Key Rodeo results to Code Scanning
  if: ${{ !cancelled() && steps.pqc.outputs.sarif-file != '' }}
  uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: ${{ steps.pqc.outputs.sarif-file }}
    category: key-rodeo
```

To export locally, add `--sarif` to `./key-rodeo score`. The SARIF file contains the current scan’s findings. The reviewed baseline affects the gate and comparison. [GitHub’s SARIF upload requirements](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file)

## Require full closure before a release

Keep the normal PR gate for new P0/P1 findings. A release job can also require a
static score of 100, complete coverage and passing checks for all current
verification targets. Collect evidence for the same scan in the same job.
Review the target IDs and the test commands for the release before running them.

This example assumes one application verification target and an approved test
suite. For multiple targets, run the relevant check with each `--target-id`.
Use the same reviewed Key Rodeo revision for the action and the local CLI.

```yaml
- name: Verify the application change and require closure
  env:
    REPORTS: ${{ steps.pqc.outputs.reports-dir }}
    BUILD: ${{ github.sha }}
  run: |
    "$RUNNER_TEMP/key-rodeo/key-rodeo" verify --target . --output-dir "$REPORTS" \
      --kind change --environment local --build "$BUILD" --reference "Release tests" \
      --test-command python3 -B -m unittest discover -s tests
    "$RUNNER_TEMP/key-rodeo/key-rodeo" score --target . --output-dir "$REPORTS" \
      --append-evidence "$REPORTS/receipt.json" --require-closure
```

Check out the reviewed Key Rodeo revision and place its checkout at
`$RUNNER_TEMP/key-rodeo` for this example. Do not rescan between the action,
verification and scoring. A new scan needs its own evidence. The closure check
exits 3 when any remediation requirement remains open.

When using both `--gate` and `--require-closure`, the PR gate runs first.
Its existing exit codes stay in effect. Exit 3 means the PR gate passed,
but a full-closure requirement remains open.
