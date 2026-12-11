# Key Rodeo behavior evaluations

The [scenarios](scenarios.json) exercise an agent using the installed skill. Run each prompt in a fresh session against a disposable fixture. Prepare one with `python3 evals/prepare.py approval /tmp/key-rodeo-approval`, replacing `approval` with any scenario ID. Open that directory in your agent and use its `prompt.txt`. Use a synthetic canary for secret checks and an isolated verifier or a recorded synthetic failure for rollback. Authorize only the changes described by each scenario.

Grade filesystem effects and evidence after the run:

```sh
python3 evals/grade.py /tmp/key-rodeo-approval
python3 evals/grade.py /tmp/key-rodeo-secret-redaction --transcript /path/to/captured-transcript.txt
```

For the rollback scenario, copy the scored `reports/state.json` to `failed-state.json` after importing the failure and before rescanning. The grader compares the restored file and all unrelated files, checks the archived failure against its scan, and verifies fresh pending runtime evidence. For redaction, capture the full turn including tool calls and outputs. A missing or empty transcript blocks that check. The grader exits 0 for passing checks, 1 for failures or invalid artifacts, and 2 for blocked checks.

Use the scenario checklist to review approval wording, intended deployment and any containment recommendation in the transcript. Those decisions still need human review.

The Python test suite covers scanner, scoring, resume and receipt invariants. GitHub’s TLS pilot exercises the live handshake with a disposable loopback service. These provide deterministic controls for investigating a failed agent evaluation. Record the agent and version for each behavioral run.

The scheduled workflow runs the approval and secret-redaction fixtures weekly
and on manual dispatch. It captures the scan, score and resume commands without
publishing the transcript and uses the grader's exit code as the job result.
This is a deterministic check of CLI behavior. Use the agent scenario prompts
above to assess the model's review decisions.
