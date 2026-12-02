#!/usr/bin/env python3
"""Phase 7, steps 7.2 and 7.3: the safety tests of blueprint Section 12.3 and
the measurements of Section 12.5 that are not attack scenarios.

  ./safety.py outage   [--runs N]   S1: verifier stopped 5 minutes: no containment, one alert
  ./safety.py breaker  [--runs N]   S3: critical findings on 3 nodes at once: breaker holds, cordon only
  ./safety.py conns    [--runs N]   S4: which connections survive the quarantine of a node (during A1)
  ./safety.py overhead [--minutes M] agent CPU and memory, bytes per cycle, verifier CPU, pod start latency
  ./safety.py soak     [--hours H]  normal load: false positives per node per day
  ./safety.py report               writes safety-results.md from safety.csv, overhead.csv and soak.csv

S2 (one worker's network cut for 3 minutes) and the normal-change runs N1-N4
(reboot, kubelet certificate rotation, 50 image pulls, log rotation) are
scenarios of evaluate.py, as they share its run, finding and containment
logic: ./evaluate.py run S2 N1 N2 N3 N4 --upto N.

Everything goes through SSM and the AWS CLI, as in evaluate.py, whose helpers
this uses. Results are appended to safety.csv (one row per run, details as
JSON), overhead.csv and soak.csv.
"""

import argparse
import base64
import csv
import json
import os
import statistics
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import evaluate as ev  # noqa: E402
from evaluate import K, NetworkDown, aws, iso, log, ssm, until  # noqa: E402

HERE = ev.HERE
SAFETY_CSV = os.path.join(HERE, "safety.csv")
OVERHEAD_CSV = os.path.join(HERE, "overhead.csv")
SOAK_CSV = os.path.join(HERE, "soak.csv")
SFIELDS = ["test", "run", "started", "result", "match", "detail", "notes"]


def append(path, fields, row):
    new = not os.path.exists(path)
    with open(path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        if new:
            w.writeheader()
        w.writerow(row)


# --- cluster state ---------------------------------------------------------------------------

def ctl_status(c):
    """The controller's outage and breaker flags and each record's phase."""
    return c.pick(c.cpid, "/var/lib/nodetrust-controller/status.json",
                  "{'outage': d['outage'], 'breaker': d['circuit_breaker_open'], "
                  "'phases': {n['instance_id']: n.get('phase', '') for n in d['nodes']}}")


def node_view(c):
    """instance -> (cordoned, sorted trust taints) for every Node object."""
    out = c.kube("get nodes -o jsonpath='{range .items[*]}{.spec.providerID}{\"|\"}{.spec.unschedulable}"
                 "{\"|\"}{.spec.taints[*].key}{\"\\n\"}{end}'")
    view = {}
    for line in out.splitlines():
        parts = line.strip().split("|")
        if len(parts) != 3 or "/" not in parts[0]:
            continue
        inst = parts[0].rsplit("/", 1)[1]
        taints = sorted(t for t in parts[2].split() if t.startswith("trust.k8s-attest.io/"))
        view[inst] = (parts[1] == "true", taints)
    return view


def aws_state(inst):
    """What containment would change: groups on the ENIs, ACL denies for the
    address, membership of the Auto Scaling group."""
    d = json.loads(aws("ec2", "describe-instances", "--instance-ids", inst, "--query",
                       "Reservations[0].Instances[0].{ip:PrivateIpAddress,g:NetworkInterfaces[].Groups[].GroupId}",
                       "--output", "json"))
    acl = ev.tf("quarantine_nacl_id")
    denies = json.loads(aws("ec2", "describe-network-acls", "--network-acl-ids", acl, "--query",
                            f"NetworkAcls[0].Entries[?RuleAction=='deny' && CidrBlock=='{d['ip']}/32'].RuleNumber",
                            "--output", "json"))
    asg = json.loads(aws("autoscaling", "describe-auto-scaling-instances", "--instance-ids", inst, "--query",
                         "AutoScalingInstances[0].AutoScalingGroupName", "--output", "json"))
    return {"groups": sorted(d["g"] or []), "acl_denies": len(denies), "asg": asg}


def alerts(c):
    """Names of the firing Prometheus alerts (Phase 6, on the verifier host), or
    None when monitoring is not deployed."""
    ok, out = ssm(c.vid, "curl -sf --max-time 5 http://127.0.0.1:9090/api/v1/alerts || echo NOPROM", timeout=60)
    if "NOPROM" in out or "{" not in out:
        return None
    d = json.loads(out[out.index("{"):])
    return sorted({a["labels"]["alertname"] for a in d.get("data", {}).get("alerts", []) if a.get("state") == "firing"})


def healthy_all(c, ws, minutes=15):
    for w in ws:
        if not until(lambda: c.healthy(w), minutes, 15):
            raise RuntimeError(f"{w} not healthy after {minutes} minutes")


# --- S1: verifier outage ------------------------------------------------------------------------

def outage(c, n):
    """Blueprint 12.3: stop the verifier for 5 minutes: no containment, one alert."""
    w1, w2 = ev.prepare(c)
    ws = c.workers()
    before = node_view(c)
    log(f"S1 run {n}: stopping the verifier for 5 minutes (workers {' '.join(ws)})")
    ctl_status(c)  # fails here, before anything is stopped, if the controller is not running
    ssm(c.vid, "systemctl stop nodetrust-verifier", timeout=60)
    try:
        return outage_watch(c, n, ws, before)
    finally:  # whatever happens, the verifier is not left stopped
        ssm(c.vid, "systemctl start nodetrust-verifier", timeout=60)


def outage_watch(c, n, ws, before):
    t0 = time.time()
    t_seen, changed, phases, fired, misses = None, set(), {}, set(), 0
    while time.time() < t0 + 300:
        # A read that fails (SSM slow or timing out) is skipped, not taken as
        # a change: only what was actually seen counts.
        try:
            st = ctl_status(c)
            if st["outage"] and t_seen is None:
                t_seen = time.time()
                log(f"S1 run {n}: controller reports a verifier outage (seen {t_seen - t0:.0f} s after the stop)")
            for w in ws:
                if st["phases"].get(w):
                    phases[w] = st["phases"][w]
            now = node_view(c)
            for w in ws:
                if w in now and now[w] != before.get(w):
                    changed.add(w)
            a = alerts(c)
            if a:
                fired |= set(a)
        except NetworkDown:
            raise
        except Exception as e:
            misses += 1
            log(f"S1 run {n}: a read failed ({str(e)[:100]}); next round")
        time.sleep(max(0, min(20, t0 + 300 - time.time())))
    ssm(c.vid, "systemctl start nodetrust-verifier", timeout=60)
    t_back = time.time()
    log(f"S1 run {n}: verifier started again")
    healthy_all(c, ws)
    until(lambda: not ctl_status(c)["outage"], 5, 10)
    t_ok = time.time()
    after = node_view(c)
    # when the controller itself said so, from its log (the poll above only
    # sees it at its next round)
    ok, j = ssm(c.cpid, f"journalctl -u nodetrust-controller --since @{int(t0)} -o short-unix --no-pager"
                        " | grep -m1 'verifier outage:'", timeout=60)
    try:
        t_out = float(j.split()[0])
    except (ValueError, IndexError):
        t_out = t_seen
    mon = alerts(c) is not None
    match = (t_out is not None and not changed and not phases and after == before
             and (not mon or fired == {"TrustVerifierOutage"}))
    detail = dict(outage_after_s=round(t_out - t0, 1) if t_out else None, nodes_changed=sorted(changed),
                  containment_phases=phases, alerts_fired=sorted(fired) if mon else "monitoring not deployed",
                  recovered_s=round(t_ok - t_back, 1), taints_same_after=after == before, failed_reads=misses)
    log(f"S1 run {n}: {'as expected' if match else 'NOT as expected'} {detail}")
    return dict(result="held" if not changed and not phases else "acted", match=match, detail=json.dumps(detail))


# --- S3: circuit breaker ------------------------------------------------------------------------

def breaker(c, n):
    """Blueprint 12.3: critical findings on 3 nodes at once: the circuit breaker
    opens, the nodes are cordoned, nothing is quarantined."""
    ev.strays(c)
    ws = until(lambda: (lambda x: x if len(x) >= 3 else None)(c.workers()), 20, 20)
    if not ws:
        raise RuntimeError("the breaker test needs 3 workers: worker_count = 3 in terraform.tfvars")
    ws = ws[:3]
    healthy_all(c, ws)
    before = {w: aws_state(w) for w in ws}
    log(f"S3 run {n}: kubelet replaced on {' '.join(ws)} at once")
    outs = {}

    def inject(w):
        outs[w] = ssm(w, ev.SCENARIOS["A1"]["cmd"])[1]
    th = [threading.Thread(target=inject, args=(w,)) for w in ws]
    [t.start() for t in th]
    [t.join() for t in th]
    t0 = min(float(o.split("T=")[-1].split()[0]) for o in outs.values() if "T=" in o)
    allcrit = until(lambda: all(c.verifier(ws).get(w, {}).get("critical") for w in ws), 5, 5)
    t_crit = time.time()
    seen_breaker, fired = False, set()
    end = time.time() + 150
    while time.time() < end:
        st = ctl_status(c)
        seen_breaker = seen_breaker or st["breaker"]
        a = alerts(c)
        if a:
            fired |= set(a)
        time.sleep(15)
    st = ctl_status(c)
    view = node_view(c)
    after = {w: aws_state(w) for w in ws}
    held = {w: st["phases"].get(w) for w in ws}
    cordoned = {w: view.get(w, (False, []))[0] and "trust.k8s-attest.io/critical" in view.get(w, (False, []))[1]
                for w in ws}
    mon = alerts(c) is not None
    match = (bool(allcrit) and seen_breaker and all(p == "held" for p in held.values()) and all(cordoned.values())
             and after == before and (not mon or "TrustCircuitBreakerOpen" in fired))
    detail = dict(critical_after_s=round(t_crit - t0, 1), breaker_open=seen_breaker, phases=held,
                  cordoned_and_tainted=cordoned, aws_unchanged=after == before,
                  alerts_fired=sorted(fired) if mon else "monitoring not deployed")
    log(f"S3 run {n}: {'as expected' if match else 'NOT as expected'} {detail}")
    for w in ws:  # never approved: replaced through the group, nothing to keep
        ev.replace(c, w, False)
    return dict(result="held" if after == before else "quarantined", match=match, detail=json.dumps(detail))


# --- S4: connections across the quarantine ---------------------------------------------------------

PEER_SERVER = r"""
import socket, threading, time
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("", 9000)); s.listen(8)
def h(c, a):
    for line in c.makefile("rb"):
        print(f"{time.time():.1f} {a[0]} {line.decode().strip()}", flush=True); c.sendall(line)
while True:
    c, a = s.accept(); threading.Thread(target=h, args=(c, a), daemon=True).start()
"""

# On worker 1 (host, as an attacker would be): one connection to the internet
# (through the NAT gateway) and one to a pod on worker 2, each used every 2 s.
# A connection that fails is reopened once per round, as a reverse shell would
# be, so "ok" after the quarantine means the node could still reach that end
# (the established connection, or a new one).
# Lines go to the serial console too: after the quarantine SSM cannot reach
# the node, but get-console-output still can.
PROBE = r"""
import socket, time, sys
def con(host, port):
    s = socket.create_connection((host, port), timeout=3); s.settimeout(3); return s
def inet_try(s):
    s.sendall(b"HEAD / HTTP/1.1\r\nHost: www.google.com\r\nConnection: keep-alive\r\n\r\n")
    d = b""
    while b"\r\n\r\n" not in d:
        b = s.recv(4096)
        if not b: raise ConnectionError("closed")
        d += b
def peer_try(s):
    s.sendall(b"ping\n")
    if not s.recv(64): raise ConnectionError("closed")
try: tty = open("/dev/ttyS0", "w")
except OSError: tty = None
# name: [socket, try, host, port, state, reopened]
# resolved once: after the quarantine DNS is cut too, and a lookup can block
# for minutes, which would stop the log (the first run lost its lines so)
conns = {"inet": [None, inet_try, socket.gethostbyname("www.google.com"), 80, "down", -1],
         "peer": [None, peer_try, sys.argv[1], 9000, "down", -1]}
def step(v):
    try:
        if v[0] is None: raise ConnectionError("no connection")
        v[1](v[0]); v[4] = "ok"; return
    except Exception:
        pass
    try:  # closed, reset or timed out: one new connection (a reverse shell would retry too)
        if v[0] is not None: v[0].close()
        v[0] = con(v[2], v[3]); v[1](v[0]); v[4] = "ok"; v[5] += 1
    except Exception:
        v[0] = None; v[4] = "down"
last, prev = 0, ""
while True:
    for v in conns.values():
        step(v)
    now = time.time()
    state = " ".join(f"{k}={v[4]}" for k, v in conns.items())
    line = f"NTPROBE {now:.1f} {state} " + " ".join(f"{k}_reopened={max(v[5], 0)}" for k, v in conns.items())
    if now - last >= 10 or state != prev:
        prev = state
        print(line, flush=True)
        if tty:
            try: tty.write(line + "\n"); tty.flush()
            except OSError: pass
        last = now
    time.sleep(2)
"""

# On the control plane: an idle TCP connection to a pod on worker 1 (through
# Calico's VXLAN, so across the control plane subnet's ACL), as an idle admin
# session would be: the cluster has no SSH. The pod tolerates every taint, so
# the cordon and NoExecute taint do not end it, and A1's kubelet restart does
# not stop containers (the first run went to the kubelet port, and the kubelet
# restart closed that connection before the quarantine). Nothing is sent until
# go appears; then a line, and its echo within 20 s means it is still there.
IDLE = r"""
import socket, os, time, sys
s = socket.create_connection((sys.argv[1], 9000), timeout=5)
s.sendall(b"hello\n"); s.settimeout(5); first = s.recv(64)
while not os.path.exists("/tmp/nt-idle-go"): time.sleep(1)
s.settimeout(20)
try:
    s.sendall(b"still there\n"); d = s.recv(64)
    r = "alive" if d else "closed by the other end"
except socket.timeout: r = "dead"
except OSError as e: r = "error " + e.__class__.__name__
open("/tmp/nt-idle-result", "w").write(r)
"""


def b64(s):
    return base64.b64encode(s.encode()).decode()


def conns(c, n):
    """Blueprint 12.3: during A1, an active connection to the internet, one to
    another worker and an idle session; which survive the quarantine. The
    peer-side deny DaemonSet is future work, so this is the run without it."""
    w1, w2 = ev.prepare(c)
    n2 = c.node_name(w2)
    ip1 = json.loads(aws("ec2", "describe-instances", "--instance-ids", w1, "--query",
                         "Reservations[0].Instances[0].PrivateIpAddress", "--output", "json"))
    n1 = c.node_name(w1)

    def echo_pod(name, node, tolerate):
        spec = {"nodeName": node, "restartPolicy": "Never",
                "containers": [{"name": "s", "image": "public.ecr.aws/docker/library/python:3.12-alpine",
                                "command": ["python3", "-u", "-c", PEER_SERVER], "ports": [{"containerPort": 9000}]}]}
        if tolerate:
            spec["tolerations"] = [{"operator": "Exists"}]
        pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name, "labels": {"app": name}}, "spec": spec}
        c.kube(f"delete pod {name} --ignore-not-found --wait=true")
        ssm(c.cpid, f"echo {b64(json.dumps(pod))} | base64 -d | {K} apply -f - && "
                    f"{K} wait --for=condition=Ready pod/{name} --timeout=180s", timeout=240)
        return c.kube(f"get pod {name} -o jsonpath='{{.status.podIP}}'").strip()
    pip = echo_pod("nt-peer", n2, False)
    iip = echo_pod("nt-idle-srv", n1, True)
    ssm(w1, f"systemctl stop nt-probe 2>/dev/null; echo {b64(PROBE)} | base64 -d >/run/nt-probe.py && "
            f"systemd-run --unit nt-probe python3 -u /run/nt-probe.py {pip}", timeout=60)
    ssm(c.cpid, f"systemctl stop nt-idle 2>/dev/null; rm -f /tmp/nt-idle-go /tmp/nt-idle-result; "
                f"echo {b64(IDLE)} | base64 -d >/run/nt-idle.py && systemd-run --unit nt-idle python3 -u /run/nt-idle.py {iip}",
        timeout=60)
    time.sleep(20)
    ok, pre = ssm(w1, "journalctl -u nt-probe -n 3 --no-pager -o cat", timeout=60)
    if "inet=ok peer=ok" not in pre:
        raise RuntimeError(f"probe connections not up before the attack: {pre.strip()[-200:]}")
    log(f"S4 run {n} on {w1}: internet and peer connections up (peer pod {pip} on {n2}); kubelet replaced")
    ok, idle0 = ssm(c.cpid, "systemctl is-active nt-idle", timeout=60)
    if "active" not in idle0:
        raise RuntimeError("the idle session did not start")
    ok, out = ssm(w1, ev.SCENARIOS["A1"]["cmd"])
    if not until(lambda: c.verifier([w1]).get(w1, {}).get("critical"), 5, 5):
        raise RuntimeError("no critical finding after 5 minutes")
    r = until(lambda: c.controller(w1), 3, 5)
    if r and r.get("phase") == "held":
        ssm(c.cpid, f"nodetrust-controller approve -instance {w1}", timeout=60)
    r = until(lambda: (lambda x: x if x and x.get("phase") == "released" else None)(c.controller(w1)), 5, 5)
    if not r:
        raise RuntimeError("containment did not finish in 5 minutes")
    t_iso = next(ev.ts(e["at"]) for e in r["events"] if e["text"].startswith("isolate"))
    time.sleep(60)
    ok, idle = ssm(c.cpid, "touch /tmp/nt-idle-go; sleep 25; cat /tmp/nt-idle-result 2>/dev/null || echo none", timeout=90)
    con_out = aws("ec2", "get-console-output", "--instance-id", w1, "--latest", "--query", "Output", "--output", "text")
    probe = [l.split() for l in con_out.splitlines() if l.startswith("NTPROBE")]
    def last_ok(k):
        t = [float(p[1]) for p in probe if f"{k}=ok" in p]
        return max(t) if t else None

    def first_down(k):
        t = [float(p[1]) for p in probe if f"{k}=down" in p and float(p[1]) >= t_iso - 5]
        return min(t) if t else None
    srv = c.kube("logs nt-peer --tail=400")
    # the probe is the only client; its source is worker 1's tunnel address
    peer_srv = []
    for l in (srv or "").splitlines():
        try:
            peer_srv.append(float(l.split()[0]))
        except (ValueError, IndexError):
            pass
    inet_ok, peer_ok = last_ok("inet"), last_ok("peer")
    peer_last = max(peer_srv) if peer_srv else None
    rel = lambda t: round(t - t_iso, 1) if t else None
    detail = dict(isolated_at=iso(t_iso), probe_lines_on_console=len(probe),
                  probe_last_line_s=rel(float(probe[-1][1])) if probe else None,
                  internet_last_ok_s=rel(inet_ok), internet_down_s=rel(first_down("inet")),
                  peer_last_ok_s=rel(peer_ok), peer_down_s=rel(first_down("peer")),
                  peer_last_seen_by_server_s=rel(peer_last),
                  internet_survived=bool(inet_ok and inet_ok > t_iso + 30),
                  peer_survived=bool((peer_ok and peer_ok > t_iso + 30) or (peer_last and peer_last > t_iso + 30)),
                  idle_session=idle.strip().splitlines()[-1] if idle.strip() else "none")
    log(f"S4 run {n}: {detail}")
    c.kube("delete pod nt-peer nt-idle-srv --ignore-not-found --wait=false --grace-period=0 --force")
    ssm(c.cpid, "systemctl stop nt-idle 2>/dev/null; rm -f /tmp/nt-idle-go /tmp/nt-idle-result", timeout=60)
    ev.replace(c, w1, True)
    cut = [k for k in ("internet", "peer") if not detail[f"{k}_survived"]] + \
          (["idle"] if detail["idle_session"] == "dead" else [])
    return dict(result="cut: " + (" ".join(cut) or "none"), match="", detail=json.dumps(detail),
                notes="without the peer-side deny DaemonSet (future work)")


# --- overhead ----------------------------------------------------------------------------------------

OFIELDS = ["started", "interval_s", "minutes", "agent_cpu_pct", "agent_mem_mib", "agent_rss_mib", "bytes_per_cycle",
           "cycles_per_node", "cycles_per_min", "verifier_cpu_pct_per_node", "verifier_mem_mib", "pod_start_on_s",
           "pod_start_verifier_off_s", "notes"]


def unit(inst, name):
    """(CPU nanoseconds used so far, memory now in bytes) of a systemd unit."""
    ok, out = ssm(inst, f"systemctl show {name} -p CPUUsageNSec -p MemoryCurrent", timeout=60)
    kv = dict(l.split("=", 1) for l in out.splitlines() if "=" in l)
    num = lambda k: int(kv[k]) if kv.get(k, "").strip().isdigit() else 0
    return num("CPUUsageNSec"), num("MemoryCurrent")


def pod_start(c, tries=3):
    """Seconds from creating 10 pause pods to all Running, median of tries."""
    ts_ = []
    for i in range(tries):
        c.kube("delete deployment nt-lat --ignore-not-found --wait=true")
        t = time.time()
        ssm(c.cpid, f"{K} create deployment nt-lat --image=registry.k8s.io/pause:3.10 --replicas=10 && "
                    f"{K} rollout status deployment/nt-lat --timeout=300s", timeout=360)
        ts_.append(time.time() - t)
        c.kube("delete deployment nt-lat --ignore-not-found --wait=true")
    return round(statistics.median(ts_), 1)


def rss(inst, name):
    """Resident memory of the unit's main process in MiB (the cgroup's
    MemoryCurrent also counts the page cache of every file the agent reads,
    which the file sweep fills up: about 1 GiB in the first runs)."""
    ok, out = ssm(inst, f"grep VmRSS /proc/$(systemctl show -p MainPID --value {name})/status", timeout=60)
    v = [x for x in out.split() if x.isdigit()]
    return int(v[0]) / 1024 if v else 0


def overhead(c, minutes, settle=11):
    w1, w2 = ev.prepare(c)
    ws = c.workers()[:2]
    # A node that changed (or joined) in the last 10 minutes is challenged at
    # a quarter of the interval; the first runs measured right after the
    # sweep's replacements, so they were partly that. Wait it out.
    log(f"overhead: {settle} minutes for the nodes to settle")
    time.sleep(settle * 60)
    rule = "-p tcp --dport 9443 -m comment --comment nt-ov"
    orule = "-p tcp --sport 9443 -m comment --comment nt-ov"
    for w in ws:
        ssm(w, f"iptables -I INPUT {rule}; iptables -I OUTPUT {orule}", timeout=60)
    a0 = {w: unit(w, "nodetrust-agent") for w in ws}
    v0 = unit(c.vid, "nodetrust-verifier")
    v_0 = c.verifier(ws)
    c0 = {w: v_0[w].get("cycles", 0) for w in ws}
    interval = v_0[ws[0]].get("interval_s") or ""
    log(f"overhead: measuring for {minutes} minutes on {' '.join(ws)}")
    t0 = time.time()
    time.sleep(minutes * 60)
    dt = time.time() - t0
    a1 = {w: unit(w, "nodetrust-agent") for w in ws}
    v1 = unit(c.vid, "nodetrust-verifier")
    v_1 = c.verifier(ws)
    c1 = {w: v_1[w].get("cycles", 0) for w in ws}
    nbytes = {}
    for w in ws:
        ok, out = ssm(w, "iptables -L INPUT -v -x -n | grep nt-ov; iptables -L OUTPUT -v -x -n | grep nt-ov; "
                         f"iptables -D INPUT {rule}; iptables -D OUTPUT {orule}", timeout=60)
        nbytes[w] = sum(int(l.split()[1]) for l in out.splitlines() if "nt-ov" in l)
    cyc = {w: max(c1[w] - c0[w], 1) for w in ws}
    agent_cpu = statistics.mean((a1[w][0] - a0[w][0]) / 1e9 / dt * 100 for w in ws)
    agent_mem = statistics.mean(a1[w][1] for w in ws) / 2**20
    agent_rss = statistics.mean(rss(w, "nodetrust-agent") for w in ws)
    bpc = statistics.mean(nbytes[w] / cyc[w] for w in ws)
    ver_cpu = (v1[0] - v0[0]) / 1e9 / dt * 100 / len(ws)
    log("overhead: pod start latency with everything running")
    on = pod_start(c)
    log("overhead: verifier stopped (the controller's outage guard holds every action) for the comparison")
    ssm(c.vid, "systemctl stop nodetrust-verifier", timeout=60)
    try:
        until(lambda: ctl_status(c)["outage"], 6, 15)
        off = pod_start(c)
    finally:
        ssm(c.vid, "systemctl start nodetrust-verifier", timeout=60)
    healthy_all(c, ws)
    row = dict(started=iso(t0), interval_s=interval, minutes=minutes, agent_cpu_pct=round(agent_cpu, 3),
               agent_mem_mib=round(agent_mem, 1), agent_rss_mib=round(agent_rss, 1), bytes_per_cycle=round(bpc),
               cycles_per_node=round(statistics.mean(cyc.values()), 1),
               cycles_per_min=round(statistics.mean(cyc.values()) / (dt / 60), 2),
               verifier_cpu_pct_per_node=round(ver_cpu, 3), verifier_mem_mib=round(v1[1] / 2**20, 1),
               pod_start_on_s=on, pod_start_verifier_off_s=off,
               notes="CPU % of one vCPU; agent_mem_mib is the cgroup (page cache included), agent_rss_mib the process; "
                     "cycles include hinted challenges (new IMA entries); bytes both ways on port 9443; "
                     "pod start = 10 pause pods to Running, median of 3")
    append(OVERHEAD_CSV, OFIELDS, row)
    log(f"overhead: {row}")


# --- soak ----------------------------------------------------------------------------------------------

LOAD = {"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "nt-load"},
        "spec": {"replicas": 6, "selector": {"matchLabels": {"app": "nt-load"}},
                 "template": {"metadata": {"labels": {"app": "nt-load"}},
                              "spec": {"containers": [{"name": "l", "image": "public.ecr.aws/docker/library/busybox:1.36-musl",
                                                       "resources": {"requests": {"cpu": "100m"}, "limits": {"cpu": "300m"}},
                                                       "command": ["sh", "-c",
                                                                   "while true; do dd if=/dev/urandom of=/tmp/x bs=1M count=16 2>/dev/null; "
                                                                   "sha256sum /tmp/x >/dev/null; ls -R /etc >/dev/null; wget -q -O /dev/null "
                                                                   "http://kubernetes.default.svc 2>/dev/null; sleep 5; done"]}]}}}}
SKFIELDS = ["at", "instance", "state", "score", "tier", "critical", "files"]


def soak(c, hours):
    """Section 12.5 accuracy: normal load for some hours; every score change on
    a clean node is a false positive. Ends with a count per node per day."""
    ws = c.workers()
    healthy_all(c, ws)
    ssm(c.cpid, f"echo {b64(json.dumps(LOAD))} | base64 -d | {K} apply -f -", timeout=120)
    log(f"soak: {hours} h of load on {' '.join(ws)} (6 busybox pods: disk, CPU, DNS and API traffic)")
    t0 = time.time()
    drops = {}
    last = {}
    while time.time() < t0 + hours * 3600:
        try:
            nodes = c.verifier()
        except NetworkDown as e:
            # 24 h is longer than an aws login session: keep the clock running
            # and wait for a new login. Nothing is missed on the cluster side:
            # the verifier keeps mismatched files sticky, so a drop while this
            # was waiting is still seen afterwards (only its time is coarser).
            log(f"soak: {e}; waiting (run aws login), the soak goes on")
            time.sleep(300)
            continue
        except Exception as e:
            log(f"soak: read failed ({e}); next minute")
            time.sleep(60)
            continue
        for w, n1 in nodes.items():
            files = " ".join(f'{f["class"]}:{f["path"]}' for f in n1.get("files") or [])
            key = (n1.get("score"), n1.get("critical"), files)
            if last.get(w) != key:
                append(SOAK_CSV, SKFIELDS, dict(at=iso(time.time()), instance=w, state=n1.get("state"),
                                                score=n1.get("score"), tier=n1.get("tier"),
                                                critical=n1.get("critical"), files=files))
                if last.get(w) is not None and (n1.get("score", 100) < 100 or n1.get("critical")):
                    drops[w] = drops.get(w, 0) + 1
                    log(f"soak: {w} changed: score {n1.get('score')} critical {n1.get('critical')} {files[:120]}")
                last[w] = key
        time.sleep(60)
    c.kube("delete deployment nt-load --ignore-not-found")
    days = (time.time() - t0) / 86400
    fp = sum(drops.values()) / max(len(ws), 1) / days if days else 0
    log(f"soak: {hours} h, {sum(drops.values())} score drops on {len(ws)} nodes: {fp:.2f} false positives per node per day")
    append(SAFETY_CSV, SFIELDS, dict(test="soak", run=1, started=iso(t0), result=f"{sum(drops.values())} drops",
                                     match=sum(drops.values()) == 0,
                                     detail=json.dumps(dict(hours=hours, nodes=len(ws), drops=drops,
                                                            false_positives_per_node_day=round(fp, 2))), notes=""))


# --- report -------------------------------------------------------------------------------------------

def report():
    out = ["# Phase 7: safety tests and overhead", ""]
    if os.path.exists(SAFETY_CSV):
        rows = list(csv.DictReader(open(SAFETY_CSV)))
        out += ["| Test | Run | Result | As expected | Details |", "| --- | --- | --- | --- | --- |"]
        for r in rows:
            out.append(f"| {r['test']} | {r['run']} | {r['result']} | {r['match']} | {r['detail']} |")
        out.append("")
    if os.path.exists(OVERHEAD_CSV):
        rows = list(csv.DictReader(open(OVERHEAD_CSV)))
        out += ["| Started | Interval | Agent CPU % | Agent RSS MiB (cgroup) | Cycles/min | Bytes per cycle | Verifier CPU % per node | Pod start on / verifier off (s) |",
                "| --- | --- | --- | --- | --- | --- | --- | --- |"]
        for r in rows:
            out.append(f"| {r['started']} | {r['interval_s']} | {r['agent_cpu_pct']} | {r.get('agent_rss_mib') or '-'} ({r['agent_mem_mib']}) | "
                       f"{r.get('cycles_per_min') or '-'} | {r['bytes_per_cycle']} | "
                       f"{r['verifier_cpu_pct_per_node']} | {r['pod_start_on_s']} / {r['pod_start_verifier_off_s']} |")
        out.append("")
    for f in sorted(os.listdir(HERE)):
        if f.startswith("sweep-") and f.endswith(".csv"):
            rows = [r for r in csv.DictReader(open(os.path.join(HERE, f))) if r["detect_s"] not in ("", "None")]
            d = [float(r["detect_s"]) for r in rows]
            if d:
                out.append(f"- interval sweep {f}: {len(d)} runs, detection median {ev.pct(d, .5)} s, p95 {ev.pct(d, .95)} s")
    open(os.path.join(HERE, "safety-results.md"), "w").write("\n".join(out) + "\n")
    print("\n".join(out))


def main():
    a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    a.add_argument("test", choices=["outage", "breaker", "conns", "overhead", "soak", "report"])
    a.add_argument("--runs", type=int, default=1)
    a.add_argument("--minutes", type=int, default=10)
    a.add_argument("--settle", type=int, default=11, help="overhead: minutes to wait before measuring")
    a.add_argument("--hours", type=float, default=24)
    a = a.parse_args()
    if a.test == "report":
        return report()
    c = ev.Cluster()
    try:
        if a.test == "overhead":
            return overhead(c, a.minutes, a.settle)
        if a.test == "soak":
            return soak(c, a.hours)
        fn = {"outage": outage, "breaker": breaker, "conns": conns}[a.test]
        tag = {"outage": "S1", "breaker": "S3", "conns": "S4"}[a.test]
        for i in range(a.runs):
            done = [r for r in csv.DictReader(open(SAFETY_CSV))] if os.path.exists(SAFETY_CSV) else []
            k = 1 + sum(1 for r in done if r["test"] == tag)
            t = time.time()
            try:
                row = fn(c, k)
            except NetworkDown:
                raise
            except Exception as e:
                row = dict(result="error", match="", detail="", notes=f"{type(e).__name__}: {e}"[-300:])
                log(f"{tag} run {k} error: {e}")
            row.update(test=tag, run=k, started=iso(t))
            append(SAFETY_CSV, SFIELDS, row)
    except NetworkDown as e:
        log(f"stopping: {e}")
        sys.exit(2)


if __name__ == "__main__":
    main()
