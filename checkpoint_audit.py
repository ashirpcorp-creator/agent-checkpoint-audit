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

def inventory_matches(snapshot,inventory):
    graph,task_ids=inventory
    return snapshot["graph_sha256"]==graph and set(snapshot["tasks"])==task_ids

def audit(previous,current,*,_inventory=None):
    """Compare adjacent snapshots. MATCH is structural, not approval or execution proof."""
    def hold(reason,violations=None):
        return {"status":"HOLD","reason":reason,"changed":0,
                "violations":violations or [],"authorization_granted":False}
    if not valid_snapshot(previous) or not valid_snapshot(current):
        return hold("INVALID_SNAPSHOT")
    if _inventory is not None and not all(inventory_matches(x,_inventory) for x in (previous,current)):
        return hold("INVENTORY_MISMATCH")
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
    out={"status":"MATCH","changed":changed,"states":counts,"current_sha256":digest(current),
         "authorization_granted":False}
    if _inventory is not None:out["inventory_match"]=True
    return out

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

def read_inventory(path,expected_digest):
    """Read once, verify exact bytes, and return a bounded graph and task-ID set."""
    if not ishash(expected_digest):
        return None,"INVENTORY_DIGEST_MISMATCH"
    try:
        with path.open("rb") as f:raw=f.read(LIMIT+1)
        if len(raw)>LIMIT:raise ValueError("Input too large")
        if hashlib.sha256(raw).hexdigest()!=expected_digest:
            return None,"INVENTORY_DIGEST_MISMATCH"
        value=json.loads(raw.decode("utf-8"),object_pairs_hook=unique)
    except (OSError,ValueError,RecursionError,UnicodeError):
        return None,"UNREADABLE_INVENTORY"
    if not isinstance(value,dict) or set(value)!={"graph_sha256","task_ids"} or not ishash(value["graph_sha256"]):
        return None,"INVALID_INVENTORY"
    ids=value["task_ids"]
    if (not isinstance(ids,list) or not 1<=len(ids)<=MAX_TASKS
        or not all(isinstance(i,str) and ID.fullmatch(i) for i in ids)
        or len(set(ids))!=len(ids)):
        return None,"INVALID_INVENTORY"
    return (value["graph_sha256"],frozenset(ids)),None

MAX_CHAIN_SNAPSHOTS=256
MAX_CHAIN_TASK_ROWS=200_000

def audit_chain(snapshots,expected_anchor,*,_inventory=None):
    """Validate a bounded, ordered history from a separately trusted anchor digest."""
    def hold(reason,index=0,checked=0):
        return {"status":"HOLD","reason":reason,"failed_transition":index,
                "validated_transitions":checked,"authorization_granted":False}
    if not isinstance(snapshots,list) or not 2<=len(snapshots)<=MAX_CHAIN_SNAPSHOTS:
        return hold("INVALID_CHAIN")
    if not ishash(expected_anchor) or not valid_snapshot(snapshots[0]) or digest(snapshots[0])!=expected_anchor:
        return hold("ANCHOR_MISMATCH")
    if _inventory is not None and not inventory_matches(snapshots[0],_inventory):
        return hold("INVENTORY_MISMATCH")
    # Bound aggregate work even when called directly rather than through file limits.
    rows=len(snapshots[0]["tasks"])
    for i in range(1,len(snapshots)):
        current=snapshots[i]
        if not valid_snapshot(current):
            return hold("INVALID_SNAPSHOT",i,i-1)
        rows+=len(current["tasks"])
        if rows>MAX_CHAIN_TASK_ROWS:
            return hold("CHAIN_ROW_LIMIT",i,i-1)
        result=audit(snapshots[i-1],current,_inventory=_inventory)
        if result["status"]!="MATCH":
            return hold(result["reason"],i,i-1)
    out={"status":"MATCH","validated_transitions":len(snapshots)-1,
         "states":result["states"],"current_sha256":result["current_sha256"],
         "authorization_granted":False}
    if _inventory is not None:out["inventory_match"]=True
    return out

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("previous",type=Path,nargs="?")
    p.add_argument("current",type=Path,nargs="?")
    p.add_argument("--chain",type=Path,help="JSON array of adjacent snapshots")
    p.add_argument("--anchor",help="Separately trusted first snapshot digest")
    p.add_argument("--inventory",type=Path,help="Independent expected graph and task inventory")
    p.add_argument("--inventory-sha256",help="Separately retained inventory file byte digest")
    args=p.parse_args(argv)
    if args.chain is not None:
        if args.previous is not None or args.current is not None or args.anchor is None:
            p.error("--chain requires --anchor and no positional inputs")
    elif args.previous is None or args.current is None or args.anchor is not None:
        p.error("Supply two snapshots or --chain with --anchor")
    inventory=None
    if (args.inventory is None)!=(args.inventory_sha256 is None):
        reason="INVENTORY_FLAGS_REQUIRED"
    elif args.inventory is not None:
        inventory,reason=read_inventory(args.inventory,args.inventory_sha256)
    else:
        reason=None
    if reason is not None:
        print(json.dumps({"status":"HOLD","reason":reason,"authorization_granted":False},sort_keys=True))
        return 1
    try:
        result=(audit_chain(read(args.chain),args.anchor,_inventory=inventory)
                if args.chain is not None else audit(read(args.previous),read(args.current),_inventory=inventory))
    except (OSError,ValueError,RecursionError,UnicodeError):
        print("Unable to read valid bounded UTF-8 JSON snapshots.",file=sys.stderr)
        return 2
    print(json.dumps(result,sort_keys=True))
    return 0 if result["status"]=="MATCH" else 1

if __name__=="__main__":raise SystemExit(main())
