"""Read-only checker for adjacent, supervisor-reviewed agent checkpoints."""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

ID=re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
HEX=re.compile(r"[a-f0-9]{64}\Z")
TOP={"graph_sha256","sequence","previous_sha256","tasks"}
FIELDS={"state","attempt","receipt_sha256","reconciliation_sha256"}
LIMIT=16_000_000
MAX_TASKS=20_000
MAX_SEQUENCE=2**53-1

def ishash(x):
    return isinstance(x,str) and HEX.fullmatch(x) is not None

def valid_state(row):
    if not isinstance(row,dict) or set(row)!=FIELDS:
        return False
    state,attempt,receipt,recon=(row[k] for k in ("state","attempt","receipt_sha256","reconciliation_sha256"))
    if not isinstance(state,str) or type(attempt) is not int:
        return False
    if state=="pending":return attempt==0 and receipt is None and recon is None
    if state=="running":return attempt in (1,2) and receipt is None and recon is None
    if state=="retryable":return attempt==1 and ishash(receipt) and recon is None
    if state=="uncertain":return attempt in (1,2) and ishash(receipt) and recon is None
    if state in ("accepted","terminal"):
        return attempt in (1,2) and ishash(receipt) and (recon is None or ishash(recon) and receipt!=recon)
    return False

def valid_snapshot(x):
    if not isinstance(x,dict) or set(x)!=TOP or not ishash(x["graph_sha256"]):
        return False
    seq=x["sequence"]
    if type(seq) is not int or not 0<=seq<=MAX_SEQUENCE:
        return False
    if (seq==0 and x["previous_sha256"] is not None) or (seq>0 and not ishash(x["previous_sha256"])):
        return False
    t=x["tasks"]
    return (isinstance(t,dict) and len(t)<=MAX_TASKS and
            all(isinstance(k,str) and ID.fullmatch(k) and valid_state(v) for k,v in t.items()))

def digest(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()

def allowed(a,b):
    if a==b:return True
    state,nxt=a["state"],b["state"]
    old_attempt,new_attempt=a["attempt"],b["attempt"]
    if state=="pending":
        return nxt=="running" and new_attempt==1
    if state=="retryable":
        return nxt=="running" and new_attempt==2
    if state=="running":
        return (nxt in ("accepted","terminal","uncertain","retryable") and new_attempt==old_attempt
                and b["reconciliation_sha256"] is None)
    if state=="uncertain":
        return (nxt in ("accepted","terminal") and new_attempt==old_attempt
                and b["receipt_sha256"]==a["receipt_sha256"] and ishash(b["reconciliation_sha256"]))
    return False

def audit(previous,current):
    """Compare adjacent snapshots. MATCH is structural, not approval or execution proof."""
    def hold(reason,violations=None):
        return {"status":"HOLD","reason":reason,"changed":0,
                "violations":violations or [],"authorization_granted":False}
    if not valid_snapshot(previous) or not valid_snapshot(current):
        return hold("INVALID_SNAPSHOT")
    if previous["graph_sha256"]!=current["graph_sha256"] or set(previous["tasks"])!=set(current["tasks"]):
        return hold("TASK_GRAPH_CHANGED")
    if current["sequence"]!=previous["sequence"]+1 or current["previous_sha256"]!=digest(previous):
        return hold("PREDECESSOR_MISMATCH")
    violations=[]
    changed=0
    for task in sorted(previous["tasks"]):
        a,b=previous["tasks"][task],current["tasks"][task]
        if not allowed(a,b):
            violations.append({"task_id":task,"from":a["state"],"to":b["state"]})
        elif a!=b:
            changed+=1
    if violations:return hold("DISALLOWED_TRANSITION",violations)
    counts={state:0 for state in ("pending","running","retryable","uncertain","accepted","terminal")}
    for task in current["tasks"].values():counts[task["state"]]+=1
    return {"status":"MATCH","changed":changed,"states":counts,"current_sha256":digest(current),
            "authorization_granted":False}

def unique(pairs):
    d={}
    for k,v in pairs:
        if k in d:raise ValueError("Duplicate JSON key")
        d[k]=v
    return d

def read(path):
    with path.open("rb") as f:data=f.read(LIMIT+1)
    if len(data)>LIMIT:raise ValueError("Input too large")
    return json.loads(data.decode("utf-8"),object_pairs_hook=unique)

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous",type=Path)
    p.add_argument("current",type=Path)
    args=p.parse_args(argv)
    try:result=audit(read(args.previous),read(args.current))
    except (OSError,ValueError,RecursionError,UnicodeError):
        print("Unable to read valid bounded UTF-8 JSON snapshots.",file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0 if result["status"]=="MATCH" else 1

if __name__=="__main__":raise SystemExit(main())
