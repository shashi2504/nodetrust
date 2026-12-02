#!/usr/bin/env python3
"""Copies the controller and verifier journal around every S2 run, every A9
run of the 120 s sweep and three A9 runs at 60 s, before the cluster is
destroyed. Only reads from the cluster; writes journals/*.log here."""
import base64, csv, glob, gzip, os
import evaluate as ev

OUT = os.path.join(ev.HERE, "journals")
CHUNK = 18000  # base64 characters per SSM read; SSM returns at most 24,000


def fetch(inst, unit, since, until, path):
    ok, out = ev.ssm(inst, f"journalctl -u {unit} --since @{int(since)} --until @{int(until)} "
                           f"-o short-iso-precise --no-pager | gzip -9 | base64 -w0 > /tmp/nt-j.b64; "
                           f"wc -c < /tmp/nt-j.b64", timeout=120)
    if not ok:
        raise RuntimeError(f"{inst}: {out[-300:]}")
    n = int(out.strip().split()[-1])
    parts = []
    for i in range(0, n, CHUNK):
        ok, out = ev.ssm(inst, f"cut -c{i + 1}-{i + CHUNK} /tmp/nt-j.b64", timeout=120)
        if not ok:
            raise RuntimeError(f"{inst}: {out[-300:]}")
        parts.append(out.strip())
    data = gzip.decompress(base64.b64decode("".join(parts)))
    open(path, "wb").write(data)
    return len(data.splitlines())


def wanted():
    for f in sorted(glob.glob(os.path.join(ev.HERE, "*.csv"))):
        name = os.path.splitext(os.path.basename(f))[0]
        rows = list(csv.DictReader(open(f)))
        if not rows or "scenario" not in rows[0] or "started" not in rows[0]:
            continue
        for r in rows:
            if not r["started"]:
                continue
            if r["scenario"] == "S2" \
                    or (name == "sweep-120" and r["scenario"] == "A9") \
                    or (name == "runs" and r["scenario"] == "A9" and r["run"] in ("1", "2", "3")):
                yield name, r


c = ev.Cluster()
os.makedirs(OUT, exist_ok=True)
for name, r in wanted():
    t0 = ev.ts(r["started"]) - 60
    t1 = t0 + (960 if r["scenario"] == "S2" else 660)
    for who, inst, unit in (("controller", c.cpid, "nodetrust-controller"),
                            ("verifier", c.vid, "nodetrust-verifier")):
        path = os.path.join(OUT, f"{name}-{r['scenario']}-{r['run']}-{who}.log")
        if os.path.exists(path):
            continue
        try:
            print(f"{os.path.basename(path)}: {fetch(inst, unit, t0, t1, path)} lines", flush=True)
        except Exception as e:
            print(f"{os.path.basename(path)}: FAILED {e}", flush=True)
