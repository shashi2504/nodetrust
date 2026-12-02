# Phase 7 results

From 50 runs in runs.csv; times in seconds, median and 95th percentile.

| Scenario | Runs | As expected | Result | Detection (med / p95) | Cordon | Isolate | Release | Nodes lost (ours / binary) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| N1 | 10 | 10/10 | clean |  |  |  |  | 0 / 0 |
| S2 | 10 | 10/10 | critical | 122.7 / 148.5 | 17.9 / 20.4 | 1.0 / 1.1 | 2.1 / 2.3 | 10 / 10 |
| N2 | 10 | 10/10 | clean |  |  |  |  | 0 / 0 |
| N3 | 10 | 10/10 | clean |  |  |  |  | 0 / 0 |
| N4 | 10 | 10/10 | clean |  |  |  |  | 0 / 0 |

Not run live:

- A3: Falco is not installed in the golden AMI; the critical-file rule for it is unit-tested (pkg/trust).
- A5: needs an agent that replays an old response; the TLS-bound nonce check is in the simulator tests (pkg/verifier client_sim_test.go).
- A6: needs an agent that sends an edited IMA log; replay mismatch is in pkg/ima tests and `make demo` part 2.

Detection is from the moment the changed file was used (worker clock) to the verifier's
finding (verifier clock). Cordon is from the finding; isolate and release are from the
operator's approval when the circuit breaker held (two workers: one critical node is 50%).
The binary baseline (blueprint 12.4) marks a node untrusted on any mismatch.
