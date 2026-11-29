# Phase 7 results

From 140 runs in runs.csv; times in seconds, median and 95th percentile.

| Scenario | Runs | As expected | Result | Detection (med / p95) | Cordon | Isolate | Release | Nodes lost (ours / binary) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| A1 | 10 | 10/10 | critical | 3.3 / 20.8 | 3.7 / 4.9 | 0.9 / 1.1 | 2.1 / 2.3 | 10 / 10 |
| A2 | 10 | 10/10 | critical | 2.1 / 20.9 | 2.4 / 4.3 | 0.9 / 0.9 | 2.0 / 2.1 | 10 / 10 |
| A4 | 10 | 10/10 | critical | 126.5 / 160.7 | 4.8 / 6.3 | 0.9 / 1.2 | 2.0 / 2.4 | 10 / 10 |
| A7 | 10 | 10/10 | critical | 2.8 / 21.5 | 3.2 / 4.1 | 0.9 / 1.0 | 2.0 / 2.2 | 10 / 10 |
| A8 | 10 | 10/10 | score warning | 2.6 / 17.4 |  |  |  | 0 / 10 |
| A9 | 10 | 10/10 | score warning | 2.0 / 21.2 |  |  |  | 0 / 10 |
| A10 | 10 | 10/10 | score degraded | 0.9 / 1.6 |  |  |  | 0 / 10 |
| A11 | 10 | 10/10 | score warning | 1.9 / 3.6 |  |  |  | 0 / 10 |
| A12 | 10 | 10/10 | critical | 1.1 / 9.5 | 2.2 / 3.7 | 0.9 / 1.1 | 2.0 / 2.2 | 10 / 10 |
| A13 | 10 | 10/10 | critical | 1.1 / 13.9 | 1.2 / 4.2 | 0.9 / 1.0 | 2.0 / 2.1 | 10 / 10 |
| A14 | 10 | 10/10 | prevented |  |  |  |  | 0 / 0 |
| A15 | 10 | 10/10 | critical | 0.9 / 3.3 | 2.7 / 4.2 | 0.9 / 1.0 | 2.0 / 2.1 | 10 / 10 |
| A16 | 10 | 10/10 | critical | 3.7 / 21.1 | 1.6 / 3.1 | 0.9 / 1.1 | 2.0 / 2.2 | 10 / 10 |
| A17 | 10 | 10/10 | prevented |  |  |  |  | 0 / 10 |

Not run live:

- A3: Falco is not installed in the golden AMI; the critical-file rule for it is unit-tested (pkg/trust).
- A5: needs an agent that replays an old response; the TLS-bound nonce check is in the simulator tests (pkg/verifier client_sim_test.go).
- A6: needs an agent that sends an edited IMA log; replay mismatch is in pkg/ima tests and `make demo` part 2.

Detection is from the moment the changed file was used (worker clock) to the verifier's
finding (verifier clock). Cordon is from the finding; isolate and release are from the
operator's approval when the circuit breaker held (two workers: one critical node is 50%).
The binary baseline (blueprint 12.4) marks a node untrusted on any mismatch.
