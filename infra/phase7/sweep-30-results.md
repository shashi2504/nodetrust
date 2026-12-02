# Phase 7 results

From 20 runs in sweep-30.csv; times in seconds, median and 95th percentile.

| Scenario | Runs | As expected | Result | Detection (med / p95) | Cordon | Isolate | Release | Nodes lost (ours / binary) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | 10 | 10/10 | critical | 3.5 / 15.7 | 1.7 / 4.8 | 0.9 / 1.1 | 2.0 / 2.2 | 10 / 10 |
| A9 | 10 | 10/10 | score warning | 1.6 / 17.5 |  |  |  | 0 / 10 |

Not run live:

- A3: Falco is not installed in the golden AMI; the critical-file rule for it is unit-tested (pkg/trust).
- A5: needs an agent that replays an old response; the TLS-bound nonce check is in the simulator tests (pkg/verifier client_sim_test.go).
- A6: needs an agent that sends an edited IMA log; replay mismatch is in pkg/ima tests and `make demo` part 2.

Detection is from the moment the changed file was used (worker clock) to the verifier's
finding (verifier clock). Cordon is from the finding; isolate and release are from the
operator's approval when the circuit breaker held (with 2 or 3 workers one critical node is over 30%).
The binary baseline (blueprint 12.4) marks a node untrusted on any mismatch.
