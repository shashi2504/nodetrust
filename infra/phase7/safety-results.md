# Phase 7: safety tests and overhead

| Test | Run | Result | As expected | Details |
| --- | --- | --- | --- | --- |
| S1 | 1 | acted | False | {"outage_after_s": 198.9, "nodes_changed": ["i-01b6c7b8719a4659a"], "containment_phases": {}, "alerts_fired": ["TrustVerifierOutage"], "recovered_s": 24.0, "taints_same_after": true} |
| S1 | 2 | held | True | {"outage_after_s": 116.6, "nodes_changed": [], "containment_phases": {}, "alerts_fired": ["TrustVerifierOutage"], "recovered_s": 23.3, "taints_same_after": true} |
| S1 | 3 | held | True | {"outage_after_s": 230.6, "nodes_changed": [], "containment_phases": {}, "alerts_fired": ["TrustVerifierOutage"], "recovered_s": 35.0, "taints_same_after": true} |
| S1 | 4 | error |  |  |
| S1 | 5 | held | True | {"outage_after_s": 86.8, "nodes_changed": [], "containment_phases": {}, "alerts_fired": ["TrustVerifierOutage"], "recovered_s": 24.3, "taints_same_after": true, "failed_reads": 0} |
| S3 | 1 | held | True | {"critical_after_s": 26.6, "breaker_open": true, "phases": {"i-01b6c7b8719a4659a": "held", "i-08b287ee596d57288": "held", "i-0fd98da29f03b90a6": "held"}, "cordoned_and_tainted": {"i-01b6c7b8719a4659a": true, "i-08b287ee596d57288": true, "i-0fd98da29f03b90a6": true}, "aws_unchanged": true, "alerts_fired": ["NodeTrustCritical", "TrustCircuitBreakerOpen"]} |
| S3 | 2 | held | True | {"critical_after_s": 26.1, "breaker_open": true, "phases": {"i-05e2030f07f00344f": "held", "i-077230af43515b441": "held", "i-07d0398dbe35b119e": "held"}, "cordoned_and_tainted": {"i-05e2030f07f00344f": true, "i-077230af43515b441": true, "i-07d0398dbe35b119e": true}, "aws_unchanged": true, "alerts_fired": ["NodeTrustCritical", "TrustCircuitBreakerOpen"]} |
| S3 | 3 | held | True | {"critical_after_s": 25.8, "breaker_open": true, "phases": {"i-01dd3e16675e474de": "held", "i-03e9875b2b7956bbc": "held", "i-0ad15b6623edb3a50": "held"}, "cordoned_and_tainted": {"i-01dd3e16675e474de": true, "i-03e9875b2b7956bbc": true, "i-0ad15b6623edb3a50": true}, "aws_unchanged": true, "alerts_fired": ["NodeTrustCritical", "TrustCircuitBreakerOpen"]} |
| S4 | 1 | cut: internet peer idle |  | {"isolated_at": "2026-11-29T09:15:06Z", "probe_lines_on_console": 12, "probe_last_line_s": 83.2, "internet_last_ok_s": 8.2, "internet_down_s": 19.2, "peer_last_ok_s": -5.2, "peer_down_s": 8.2, "peer_last_seen_by_server_s": -0.2, "internet_survived": false, "peer_survived": false, "idle_session": "dead"} |
| S4 | 2 | cut: internet peer idle |  | {"isolated_at": "2026-11-29T09:25:51Z", "probe_lines_on_console": 13, "probe_last_line_s": 83.2, "internet_last_ok_s": 8.2, "internet_down_s": 19.2, "peer_last_ok_s": -7.5, "peer_down_s": 8.2, "peer_last_seen_by_server_s": -0.2, "internet_survived": false, "peer_survived": false, "idle_session": "dead"} |
| S4 | 3 | cut: internet peer idle |  | {"isolated_at": "2026-11-29T09:32:26Z", "probe_lines_on_console": 11, "probe_last_line_s": 65.2, "internet_last_ok_s": 6.1, "internet_down_s": 17.1, "peer_last_ok_s": -4.8, "peer_down_s": 6.1, "peer_last_seen_by_server_s": -2.3, "internet_survived": false, "peer_survived": false, "idle_session": "dead"} |
| soak | 1 | 0 drops | True | {"hours": 24.0, "nodes": 3, "drops": {}, "false_positives_per_node_day": 0.0} |

| Started | Interval | Agent CPU % | Agent RSS MiB (cgroup) | Cycles/min | Bytes per cycle | Verifier CPU % per node | Pod start on / verifier off (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 2026-12-01T07:46:07Z | 60 | 2.458 | 21.6 (1002.4) | 6.83 | 137642 | 0.209 | 5.8 / 5.7 |
| 2026-12-01T08:21:44Z | 30 | 3.053 | 21.3 (1001.0) | 8.1 | 133669 | 0.262 | 5.8 / 5.6 |
| 2026-12-01T08:59:58Z | 120 | 1.629 | 20.7 (1000.8) | 4.4 | 137810 | 0.15 | 5.4 / 5.5 |

- interval sweep sweep-120.csv: 20 runs, detection median 17.6 s, p95 21.0 s
- interval sweep sweep-30.csv: 20 runs, detection median 2.9 s, p95 20.1 s
