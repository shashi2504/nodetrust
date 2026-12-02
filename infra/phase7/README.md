# Phase 7: evaluation

Blueprint Section 12: attack scenarios, normal-change runs and safety
tests on the NitroTPM cluster, each at least 10 times, with the median and
95th percentile, and a comparison with a binary-verdict baseline.

## Step 7.1: attack scenarios

`evaluate.py` runs the scenarios one run at a time on worker 1 (worker 2
stays clean as the healthy peer) and appends one row per run to
`runs.csv`; the verifier's and controller's evidence for each run is kept
in `raw/<scenario>-<run>/`. `./evaluate.py list` prints every scenario,
what it does and what it should give.

| # | Live action on worker 1 | Expected |
| --- | --- | --- |
| A1 | kubelet changed (one byte appended) and restarted | critical-binary, critical path |
| A2 | containerd changed and restarted | critical-binary, critical path |
| A4 | attestation agent stopped | evidence-missing after 2 minutes, critical path |
| A7 | a changed kernel staged in /boot (no reboot) | boot-file at the next sweep, critical path |
| A8 | /usr/bin/yes changed and run | 90, warning, isolated |
| A9 | unknown binary in /usr/local/bin run | 90, warning, isolated |
| A10 | kubelet and containerd config edited, both restarted | 72.5, degraded, sudden |
| A11 | four config edits 5 minutes apart, each read | 80, warning, gradual |
| A12 | kubelet changed and then frozen (cannot evict) | critical path; pods still move to the other node |
| A13 | runc changed, never run | critical-binary at the next sweep |
| A14 | a binary run from a memfd | refused (vm.memfd_noexec=2), node stays healthy |
| A15 | overlay over /usr/bin in a private mount namespace | mount-overlay, critical path |
| A16 | canary blocked (stands in for a frozen IMA) | ima-canary, critical path |
| A17 | a binary run from /dev/shm, directly and through ld.so | refused (noexec) |

Not run live: A3 (Falco is not in the golden AMI; its critical-file rule
is unit-tested), A5 and A6 (they need an agent that replays an old response
or sends an edited log; covered by the simulator tests and pkg/ima tests).

Measured per run: whether the finding matches, the detection time (from
the moment the changed file was used, worker clock, to the verifier's
finding, verifier clock; both hosts use the Amazon Time Sync Service), the
score, tier and drift class, and for the critical path the time to each
containment step. With two workers the circuit breaker always holds a
critical node (1 of 2 is over 30%), so the runner approves it; isolate,
snapshot, replace and release are timed from that approval. The baseline of
blueprint 12.4 (any mismatch makes the node untrusted, NoExecute) is worked
out from the same findings, as nodes lost per scenario.

After a critical run the quarantined instance is terminated through the
controller (snapshot kept): the account's 8-vCPU limit has no room for the
replacement while it runs. After a score run worker 1 is replaced through
the Auto Scaling group. A14 and A17 leave the node unchanged.

### Run

Cluster up as in Phase 6 (verifier, live controller). Then:

```
cd infra/phase7
./evaluate.py run A9 A1 A14            # a first try, one run each
./evaluate.py run A1 A2 A4 A7 A8 A9 A10 A12 A13 A14 A15 A16 A17 --runs 2
./evaluate.py run A11 --runs 2         # 15 minutes per run
./evaluate.py report                   # writes results.md
```

A run that fails is recorded with result "error" and the runner goes on.
If this machine loses its network to AWS for about 8 minutes, or the AWS
session expires, the runner records nothing and stops (exit 2): the first
campaign attempt lost 20 runs to a laptop that went offline, each one
reported as "fewer than two InService workers". At the start of every run
it also terminates any worker that is running outside the Auto Scaling
group (a contained node whose run stopped early), which would otherwise
hold the 8-vCPU limit.

The 10-run campaign, resumable:

```
systemd-inhibit --what=sleep:idle --why=nodetrust-campaign \
  python3 -u ./evaluate.py run A1 A2 A4 A7 A8 A9 A10 A12 A13 A14 A15 A16 A17 A11 --upto 10 2>&1 | tee -a campaign.log
```

`--upto 10` runs rounds until every scenario has 10 counted runs, so after
a stop (aws login, network) the same command carries on where it was.

## Steps 7.2 and 7.3: safety tests, normal change, overhead

Blueprint 12.2, 12.3 and 12.5 beyond the attacks. Two tools:

- `evaluate.py` has the runs that share the attack runner's logic. S2 cuts
  worker 1's whole network for 3 minutes (a systemd timer lifts it, as SSM is
  cut too); by design that is the critical path once the 2-minute grace for
  missing evidence is over, the cost of failing closed. N1 to N4 are the
  normal changes: reboot, kubelet client certificate rotation (new key, CSR
  signed with the node's own credentials and approved by
  kube-controller-manager, new pem, kubelet restarted, as kubelet's own
  rotation does), pulling 50 images (ECR Public and registry.k8s.io), and log
  rotation. A normal run is as expected when the node has no critical
  finding, never drops below 100, and is healthy at the end.
- `safety.py` has the rest:
  - S1 `outage`: the verifier is stopped for 5 minutes. Expected: the
    controller reports an outage (after its 3-minute staleness limit), no
    Node object changes (no taint, no cordon), no containment record, the one
    alert TrustVerifierOutage (a sixth rule, added to Phase 6 for this), and
    everything back to healthy once the verifier is started again.
  - S3 `breaker`: the kubelet is replaced on 3 workers at once. Expected:
    all three critical, the circuit breaker open, all three cordoned and
    tainted critical:NoExecute, held (never approved), and nothing changed in
    AWS (groups, ACL entries, Auto Scaling membership), alert
    TrustCircuitBreakerOpen. Needs `worker_count = 3` (the vCPU quota is now
    16). The three nodes are then replaced through the group.
  - S4 `conns`: during A1, worker 1 keeps a connection to the internet
    (HTTP keep-alive to www.google.com through the NAT gateway) and one to a
    pod on worker 2, and the control plane keeps an idle TCP connection to
    worker 1's kubelet port (the cluster has no SSH; this is the long-lived
    management connection it has). After the quarantine the worker cannot be
    reached by SSM, so its probe also writes to the serial console, read with
    get-console-output; the peer pod logs what it receives. This is the run
    without the peer-side deny DaemonSet, which is future work.
  - `overhead`: agent CPU and memory (systemd accounting), bytes per cycle
    (iptables counters on the agent's port), verifier CPU per node, and pod
    start latency (10 pause pods) with everything running and with the
    verifier stopped (the outage guard holds every action meanwhile).
  - `soak`: hours of normal load (6 busybox pods doing disk, CPU, DNS and API
    work); every score change on a clean node is a false positive, reported
    per node per day.
  - `report` writes safety-results.md.

### Results (Nov 29 - Dec 2)

- S1 verifier outage, 3 runs (after the fix below): as expected every time.
  The controller declared the outage 87 s after the stop (outage_after is
  90 s), no Node object changed, no containment, TrustVerifierOutage the
  only alert, all healthy 23-35 s after the restart.
- S3 three nodes critical at once, 3 runs: as expected every time. All
  three critical within 26 s, the breaker open, all held, cordoned and
  tainted critical:NoExecute, nothing changed in AWS,
  TrustCircuitBreakerOpen fired.
- S4 connections during A1's quarantine, 3 runs: all three cut every time.
  The internet connection (through the NAT gateway) last worked 6-8 s
  after the isolation and was down by 17-19 s (the ACL entry takes a few
  seconds); the peer pod on another worker last heard from worker 1 0.2-2.3
  s before the isolation finished; the idle session from the control plane
  was dead. One kind was not tried: a direct host-to-host TCP connection
  between workers on a port their security group allows.
- S2 network cut, 10 runs: critical (evidence-missing) every time and
  contained. From the cut to the cordon: 141 s median (135-165 s). The
  runner's numbers split this as 122.7 s to the finding and 17.9 s to the
  cordon, but the 17.9 s is how the finding is time-stamped, not the
  controller (see "What the logs showed"): the cordon comes 3.4 s after the
  verifier publishes the finding, as in the attack runs.
- N1 reboot, N2 kubelet certificate rotation, N3 50 image pulls, N4 log
  rotation, 10 runs each: clean every time (no critical finding, the score
  never below 100, healthy at the end). Results: normal-results.md.

- Interval sweep (A9 and A1, 10 runs each at 30 s and 120 s; 60 s is the
  campaign): detection hardly depends on the interval. A1 median 3.5 s
  (30 s), 3.3 s (60 s), 2.8 s (120 s); p95 about 16-21 s at every
  interval. The reason is the hint channel: the verifier long-polls each
  agent, which answers as soon as the IMA log grows, so a used file is
  challenged within seconds whatever the interval. A9 at 120 s is the
  exception (median 19.5 s against 1.6 s at 30 s and 2.0 s at 60 s): 7 of
  its 10 runs hit a node that had joined under a minute before and was
  still in its first file sweep (see "What the logs showed"). The interval
  mostly sets the overhead and the worst case when hints fail.
- Overhead, first measurement (overhead-first.csv): agent CPU 1.0 % of one
  vCPU at 60 s (1.3 % at 30 s, 0.5 % at 120 s), verifier CPU 0.1-0.2 % per
  node, 137-188 kB per cycle, pod start latency the same with the verifier
  running or stopped (5.4-5.6 s for 10 pods). Two flaws, so it is measured
  again: the agent's memory (about 1 GiB) was the cgroup's, which counts
  the page cache of every file the sweep reads, not the process; and it ran
  right after the sweep runs had replaced the workers, when new nodes are
  challenged at a quarter of the interval. The cycles counted include the
  hinted ones: about 5 per minute per node at 60 s, not 1.
- Overhead, re-run (Dec 1, after an 11-minute settle, memory as the
  process RSS): agent CPU 2.5 % of one vCPU at 60 s (3.1 % at 30 s, 1.6 % at
  120 s), agent RSS about 21 MiB at every interval, 134-138 kB per cycle,
  6.8 challenges per minute per node at 60 s (8.1 at 30 s, 4.4 at 120 s;
  the hints add a challenge whenever the IMA log grows), verifier CPU 0.21 %
  per node at 60 s (0.26 % at 30 s, 0.15 % at 120 s), pod start of 10 pods
  5.4-5.8 s with the verifier running and 5.5-5.7 s with it stopped. The
  agent CPU is higher than in the first run, which was on fresh nodes and
  over a different window; the re-run is the number reported.
- Soak, 24 h (Dec 1-2): 3 workers, 6 load pods (disk, CPU, DNS and API
  traffic), the verifier at 60 s. No score drop and no critical finding on
  any node: 0.00 false positives per node per day. The runner on the laptop
  could not read the verifier for about 1 h 50 min in all (expired aws login
  sessions and one network drop); nothing on the cluster stops in that
  time, and a drop would still show afterwards because mismatched files stay
  until the node is replaced (a critical finding would have replaced the
  node, and the same three instances were still there after the soak).
- A4 rerun with the fixed evidence rule (a4-v2.csv, Dec 2): 10 of 10
  critical and contained. Detection 118.7 s median (72-132 s, p95 130.7),
  against 126.5 s in the campaign with the old rule; it can now come under
  2 minutes after the stop, because the grace counts from the last valid
  quote, which came before the stop. Cordon 5.5 s, isolate 0.9 s, Node
  deleted 2.0 s after approval.

### What the safety tests found

- S1 run 1 (Nov 29): the controller declared the outage only when every
  node's last update was older than max_age (3 minutes). The verifier
  publishes each healthy node once a minute, so the nodes went stale one
  after another, and in between the first stale node looked like a node
  that went silent while the others were fine: it got the unattested taint
  until the outage was declared 199 s after the stop (removed again
  afterwards). Fixed in pkg/controller: an outage is also declared when the
  newest update of any node is older than outage_after (90 s, less than
  max_age), which comes before any node is stale, and for outage_after
  after an outage a stale state alone causes no action while the verifier
  republishes the nodes one by one. Unit test TestOutageNodesStaleOneByOne;
  run 1 stays in safety.csv as the run that found it.

- S2, first two runs (Nov 29): a worker cut off for 3 minutes was never
  critical. The 2-minute grace for missing evidence was counted from the
  first failed challenge, not from the last valid quote as 6.3 and the
  Phase 4 README say. With a cut network the first challenge comes up to one
  interval after the cut and each try waits for its timeout, so the grace
  ran past the end of the cut (a stopped agent, A4, refuses at once, which
  is why A4 was found). Fixed in pkg/verifier (track.go): the grace counts
  from the last valid quote. Unit tests replay the S2 timing (critical
  before the cut ends; the old rule fails the test) and a reboot (N1: about
  45 s of boot, under 2 minutes without a quote, interval included; not
  critical). The campaign's A4 times (126 s median) were measured with the
  old rule; with the new one A4 is found up to one interval earlier. The
  two S2 runs were taken out of normal.csv.
- N2, first runs: the runner's read of the node's track went past the SSM
  output limit after a kubelet certificate rotation (long event details),
  so those runs ended in an error; the read is now cut down. The first N2
  run that finished then scored 70 (degraded): about 60 unknown files, all
  under /var/snap/amazon-ssm-agent/.../.kube/cache, the discovery cache of
  the kubectl the test itself ran as root through SSM. A false positive of
  the test, not of the rotation; N2 now makes the API calls with curl, as
  the kubelet does from memory, and the row was taken out. It does show a
  real source of false positives: an operator running kubectl as root on
  a worker leaves a cache that is read as root and counts as unknown files.
- S2 after the fix: critical (evidence-missing) 122 s after the cut, and
  contained.

### What the logs showed (Dec 2)

Before the cluster was destroyed, collect.py copied the controller and
verifier journals around every S2 run and every A9 run of the 120 s sweep
(journals/, not pushed: instance IDs and private IPs). With the track and
controller records in raw-normal/ and raw-sweep-120/:

- S2 cordon 17.9 s: the controller is not slow. When the grace runs out
  during a cycle, the verifier records the finding at the time of that
  cycle's first failed attempt, then retries the challenge once (10 s
  timeout and a 2 s pause) and publishes only when the retry has failed,
  about 17 s later. Run 1: track `critical 18:54:10`, verifier journal
  `18:54:27`, controller cordon `18:54:30.45`. The runner measures the
  cordon from the first time. Runs 4 and 6 (3.4 s) had the finding
  published without that wait. A small fix for later: no retry once the
  grace is already over, or stamp the finding when it is published.
- A9 19.5 s at 120 s: the 7 slow runs (18-21.5 s) were all on a node that
  had joined 39-55 s before and whose first file sweep was not finished
  (`sweep ... (partial)` in the journal). Until a full sweep is done, every
  cycle runs one with a 20 s budget, so a hinted challenge waits for the
  running cycle and then for its own sweep. Two of the three fast runs
  (0.6-1.5 s) were on settled nodes; run 6, also on a new node, was fast,
  most likely because the use landed just before a quote. At 30 s and 60 s
  new nodes are challenged every 7.5 or 15 s, so their sweep usually ends
  before the attack. This is the most likely reading of the logs, not a
  proven cause. A possible fix for later: let a hinted challenge skip the
  pending full sweep, so the sweep does not hold back the finding.

### Run

Cluster up as for the campaign, with `worker_count = 3` in
infra/cluster/terraform.tfvars, the verifier, the live controller and the
monitoring (Phase 6, for the alerts). Then:

```
./safety.py outage --runs 3
./safety.py breaker --runs 3
./safety.py conns --runs 3
NT_RUNS=normal.csv ./evaluate.py run S2 N1 N2 N3 N4 --upto 10
./safety.py overhead --minutes 15                 # at the default 60 s interval
INTERVAL=30 ../phase4/deploy-verifier.sh          # then, for the sweep:
NT_RUNS=sweep-30.csv ./evaluate.py run A9 A1 --upto 10 && ./safety.py overhead --minutes 15
INTERVAL=120 ../phase4/deploy-verifier.sh
NT_RUNS=sweep-120.csv ./evaluate.py run A9 A1 --upto 10 && ./safety.py overhead --minutes 15
INTERVAL=60 ../phase4/deploy-verifier.sh
./safety.py soak --hours 24
./safety.py report
NT_RUNS=a4-v2.csv ./evaluate.py run A4 --upto 10   # A4 under the fixed evidence rule
NT_RUNS=a4-v2.csv ./evaluate.py report
./collect.py                                       # journals for S2 and A9 at 120 s, before destroy
```

The 60 s point of the sweep is the campaign itself. The rolling replacement
onto a new AMI (N5, blueprint 12.2) needs a second golden AMI with its own
signed manifest and boot policy; it was not run and is left as future work.

## Campaign: 10 runs per scenario (Nov 28-29)

140 counted runs, 10 per live scenario, on the rebuilt cluster with the
fixes from the trial (policy, NACL cleanup, controller, runner). Full table:
[results.md](results.md); every row is in runs.csv.

- Every run gave the expected result: 140 of 140.
- Critical attacks (A1, A2, A4, A7, A12, A13, A15, A16, 80 runs): all found
  and all contained. Detection median 0.9 to 3.7 s, 95th percentile up to
  about 21 s (the change lands somewhere in the 60 s cycle of a healthy
  node); A4 126.5 s median and 160.7 s p95 (2-minute grace for missing
  evidence plus up to one cycle). Cordon 1.2 to 4.8 s after the finding.
  After the operator's approval: isolated in 0.9 s (p95 at most 1.2 s),
  Node object deleted in 2.0 to 2.1 s (p95 at most 2.4 s).
- Score attacks (A8, A9, A10, A11, 40 runs): exact score, tier and drift
  class every time (90 warning isolated, 72.5 degraded sudden, 80 warning
  gradual). No node lost; the binary baseline would have lost all 40.
- A14 (memfd) refused 10 of 10, node healthy. A17 (/dev/shm) refused 10 of
  10, and the ld.so attempt was measured and scored every time (90 warning);
  no node lost, the baseline would have lost 10.
- Nodes lost: ours 80 (exactly the critical runs), the binary baseline 130.
- The network ACL had no deny entries left at the end: Terminate removed
  each quarantined node's entries (the trial had filled it after about 18).
- No stray workers and no network stops in the run that finished; the
  first attempt (Nov 26) lost 20 runs to this machine going offline, all
  dropped as runner errors, and its 8 good runs are counted.

## Trial: 2 runs per scenario (Nov 25-26)

A first pass of every live scenario, 2 runs each (3 for A1, A9 and A14,
which were also in the first try), 30 counted runs. The full results are in
[trial-results.md](trial-results.md) and trial-runs.csv.

- Every run gave the expected finding (30 of 30). 15 of the 16 critical
  runs were contained; A15 run 2 was not (see below).
- Critical attacks (A1, A2, A4, A7, A12, A13, A15, A16): found and
  contained (but A15 run 2). Detection median 1 to 5 s, at most about 21 s (where the change
  falls in the 30 s cycle); A4 126 s, which is the 2-minute grace for
  missing evidence plus one cycle. Cordon 1 to 5 s after the finding. After
  the operator's approval: isolated in 0.9 s, evidence snapshot 1.5 s,
  detached 2.0 s, Node object deleted 2.0 s.
- A12: with the kubelet frozen, the 4 pods were running on the other node
  22 s after the approval (run 1; run 2 see below).
- Score attacks: A8 and A9 90 warning isolated, A10 72.5 degraded sudden,
  A11 80 warning gradual. The binary baseline would have lost the node in
  every one of these runs (11 nodes); ours lost none.
- A14 (memfd): refused every time, node stays healthy at 100.
- A17 (/dev/shm): refused both ways every time, but the ld.so attempt is
  still measured (IMA measures the file when ld.so maps it, before the
  noexec check refuses the mapping), so the node goes to 90 warning with
  `unknown:/dev/shm/nt-a17`. Prevented, and the attempt is visible.

### What the trial found

- The network ACL filled up. Isolate adds two deny entries (in and out)
  per quarantined node, and nothing removed them after the node was
  terminated. AWS allows 20 entries per direction, so after about 18
  contained runs A15 run 2 failed with NetworkAclEntryLimitExceeded: the
  node was found, cordoned and tainted NoExecute, but never isolated, and
  the controller retried every 5 s until the runner gave up and
  terminated it. A stale entry is also a risk on its own: a new worker
  that gets the old address would be cut off. Fixed in
  pkg/provider/aws: Terminate removes the instance's entries, and
  Isolate first removes every entry whose address no longer belongs to a
  quarantined instance (terminated elsewhere, or reused by a new worker).
  The controller's IAM policy gains ec2:DeleteNetworkAclEntry. Tested
  with 30 contained nodes in a row on the fake EC2 (2 entries left).
- Two controller fixes from the same run: when a step fails because the
  instance is already terminated, the controller records it as "gone",
  deletes the Node object and stops (it used to retry for ever), and an
  error that repeats every round is recorded once, so it does not push
  the earlier events out of the record (it kept only the last 40, all
  the same error, and the first cause had to be read from the journal).

- A false positive in normal operation. At 00:00 UTC dpkg-db-backup.timer
  copies the package database to /var/backups/*.0 and reads it as root.
  Both workers went to 70 degraded (four unknown files). A12 run 2 fell on
  midnight: its healthy peer was degraded too, its NoSchedule taint kept
  the pods pending, and they did not move within 10 minutes. The four file
  patterns are now runtime in infra/phase2/runtime-policy.json (exact
  names, so a binary dropped into /var/backups is still unknown; tested in
  pkg/imapolicy). The same kind of miss as logrotate in Phase 6: daily
  timers only show up in runs that cross their time.
- Runner bugs, fixed: writing to a running kubelet fails (now copy and
  rename); the controller's state.json and the verifier's status.json grow
  past the 24,000-character SSM output limit after a few runs (the host
  now prints only the entries asked for); step times are taken from the
  controller's own approval event; for A12 and A15 the start time was
  taken after the attack had begun.
- The 8-vCPU limit: when a run failed after containment, the detached
  instance kept its 2 vCPUs, the Auto Scaling group could not launch a
  replacement, and the next two runs timed out waiting for workers (the 2
  runs not counted, besides the first A1 inject). Terminating the instance
  through the controller freed it.
