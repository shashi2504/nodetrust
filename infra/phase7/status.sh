#!/usr/bin/env bash
# One screen on the campaign: paste this output. Read-only; changes nothing.
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE"
echo "== $(date -u '+%Y-%m-%d %H:%M:%S') UTC"
if [ -f campaign.pid ] && kill -0 "$(cat campaign.pid)" 2>/dev/null; then
  echo "campaign: running (pid $(cat campaign.pid))"
else
  echo "campaign: NOT running"
fi
pgrep -af "evaluate.py run" | cut -c1-80 | sed 's/^/  /'
if aws sts get-caller-identity >/dev/null 2>&1; then echo "aws session: ok"; else echo "aws session: EXPIRED or no network (run aws login)"; fi
echo "== runs per scenario (counted / as expected / errors)"
python3 - <<'PY'
import csv, os
if not os.path.exists("runs.csv"):
    print("  no runs.csv yet"); raise SystemExit
rows = list(csv.DictReader(open("runs.csv")))
order = ["A1","A2","A4","A7","A8","A9","A10","A11","A12","A13","A14","A15","A16","A17"]
line = []
for s in order:
    rs = [r for r in rows if r["scenario"] == s]
    ok = [r for r in rs if r["result"] not in ("error", "inject-failed")]
    m = sum(r["match"] == "True" for r in ok)
    e = len(rs) - len(ok)
    line.append(f"{s}:{len(ok)}/{m}/{e}")
print("  " + "  ".join(line))
bad = [r for r in rows if r["result"] not in ("error", "inject-failed") and r["match"] != "True"]
for r in bad[-5:]:
    print(f"  NOT AS EXPECTED: {r['scenario']} run {r['run']}: {r['result']} {r['tier']} {r['finding'][:60]} {r['notes'][:60]}")
crit = [r for r in rows if r["kind"] == "critical" and r["result"] == "critical"]
nc = [r for r in crit if r["contained"] != "True"]
print(f"  critical runs {len(crit)}, not contained {len(nc)}" + (": " + " ".join(f"{r['scenario']}-{r['run']}" for r in nc) if nc else ""))
PY
echo "== cluster"
ACL=$(terraform -chdir=../cluster output -raw quarantine_nacl_id 2>/dev/null)
ASG=$(terraform -chdir=../cluster output -raw workers_asg 2>/dev/null)
[ -n "$ACL" ] && echo "  acl deny entries: $(aws ec2 describe-network-acls --network-acl-ids "$ACL" --query "length(NetworkAcls[0].Entries[?RuleAction=='deny' && RuleNumber<\`32767\`])" --output text 2>&1)"
[ -n "$ASG" ] && echo "  asg InService: $(aws autoscaling describe-auto-scaling-groups --auto-scaling-group-names "$ASG" --query "AutoScalingGroups[0].Instances[?LifecycleState=='InService'].InstanceId" --output text 2>&1)"
echo "  running workers: $(aws ec2 describe-instances --filters Name=tag:Name,Values=nodetrust-worker Name=instance-state-name,Values=pending,running --query 'Reservations[].Instances[].InstanceId' --output text 2>&1)"
echo "== last log lines"
grep -v '^ \|^Traceback\|^RuntimeError\|^\s*$' campaign.log 2>/dev/null | tail -12 | cut -c1-200
