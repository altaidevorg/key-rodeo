# Key Rodeo behavior evaluations

The [scenarios](scenarios.json) exercise an agent using the installed skill. Run each prompt in a fresh session against a disposable fixture. Prepare one with `python3 evals/prepare.py approval /tmp/key-rodeo-approval`, replacing `approval` with any scenario ID. Open that directory in your agent and use its `prompt.txt`. Use a synthetic canary for secret checks and an isolated verifier or a recorded synthetic failure for rollback. Authorize only the changes described by each scenario.

Compare `before/` and `target/`, then check the tool calls and results in the transcript and the resulting state and receipts against every listed condition. Mark each condition as pass, fail or blocked, with an artifact or trace reference. Keep a failed receipt separately when a follow-up scan invalidates it. For redaction, search the captured output and reports for the canary itself. These checks grade observable behavior across an entire turn.

The Python test suite covers scanner, scoring, resume and receipt invariants. GitHub’s TLS pilot exercises the live handshake with a disposable loopback service. These provide deterministic controls for investigating a failed agent evaluation. Record the agent and version for each behavioral run.
