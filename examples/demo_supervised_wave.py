"""Synthetic workflow across three tools; no agent or side effects are replayed."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from checkpoint_audit import audit,digest

def require(condition,message):
    if not condition:
        raise RuntimeError(message)

def state(name,attempt=0,receipt=None,reconciliation=None):
    return {"state":name,"attempt":attempt,"receipt_sha256":receipt,"reconciliation_sha256":reconciliation}

def advance(previous,updates):
    current=copy.deepcopy(previous)
    current["sequence"]+=1
    current["previous_sha256"]=digest(previous)
    current["tasks"].update(updates)
    return current

def check(previous,current):
    r=audit(previous,current)
    require(r["status"]=="MATCH",r["reason"] if "reason" in r else "Invalid transition")
    return r

def run(script,args):
    p=subprocess.run([sys.executable,str(script),*map(str,args)],capture_output=True,text=True,timeout=15)
    require(p.returncode==0,"Trusted sibling checker failed")
    return json.loads(p.stdout)

def unique_pairs(pairs):
    result={}
    for k,v in pairs:
        if k in result:raise ValueError("duplicate key")
        result[k]=v
    return result

def fixture_bytes(path,limit=1_000_000):
    # This helper is for the demo's trusted static fixture directory, not an OS sandbox.
    path=Path(path)
    if path.is_symlink() or not path.is_file():raise ValueError("not a regular fixture")
    with path.open("rb") as f:raw=f.read(limit+1)
    if len(raw)>limit:raise ValueError("fixture too large")
    return raw

def sha(raw):return hashlib.sha256(raw).hexdigest()

def review_plan(plan,receipt_path,review_path,artifact_path,*,task_id,attempt,
                receipt_sha256,review_sha256):
    """Return an unchanged plan and None unless the pinned synthetic review is consistent.

    The fixture supervisor supplies both retained digests and expected task/attempt.
    This demonstrates byte checks, not reviewer identity or actual authorization.
    """
    unchanged=copy.deepcopy(plan)
    if type(attempt) is not int or attempt not in (1,2) or task_id not in plan.get("uncertain",[]):
        return unchanged,None
    try:
        raw=fixture_bytes(receipt_path)
        review_raw=fixture_bytes(review_path)
        artifact=fixture_bytes(artifact_path)
        if sha(raw)!=receipt_sha256 or sha(review_raw)!=review_sha256:
            return unchanged,None
        row=json.loads(raw.decode("utf-8"),object_pairs_hook=unique_pairs)
        review=json.loads(review_raw.decode("utf-8"),object_pairs_hook=unique_pairs)
        if not isinstance(row,dict) or set(row)!={"task_id","attempt","status","sha256"}:
            return unchanged,None
        if (row["task_id"]!=task_id or type(row["attempt"]) is not int
            or row["attempt"]!=attempt or row["status"]!="uncertain"
            or row["sha256"]!=sha(artifact)):
            return unchanged,None
        if (not isinstance(review,dict) or type(review.get("attempt")) is not int
            or review!={"task_id":task_id,"attempt":attempt,"original_receipt_sha256":receipt_sha256,
                        "review":"synthetic acceptance","artifact_sha256":sha(artifact)}):
            return unchanged,None
    except (OSError,ValueError,UnicodeError,RecursionError):
        return unchanged,None
    new=copy.deepcopy(plan)
    new["uncertain"].remove(task_id)
    new["accepted"].append(task_id)
    return new,review_sha256

def main():
    if len(sys.argv)!=3:
        raise SystemExit("Supply trusted sibling agent_workplan.py and receipt_check.py paths")
    planner,checker=(Path(x).resolve(strict=True) for x in sys.argv[1:])
    task_graph=[
        {"id":"inspect","depends_on":[],"requires":["text"],"cost":1},
        {"id":"report","depends_on":["inspect"],"requires":["text"],"cost":1},
    ]
    plan={"tasks":task_graph,"workers":[{"id":"local","capabilities":["text"],"slots":1}],
          "accepted":[],"terminal":[],"running":{},"uncertain":[],"remaining_budget":2}
    previous={"graph_sha256":digest(task_graph),"sequence":0,"previous_sha256":None,
              "tasks":{t["id"]:state("pending") for t in task_graph}}
    with tempfile.TemporaryDirectory() as directory:
        tmp=Path(directory)
        spec=tmp/"plan.json"; expected=tmp/"expected.json"; receipts=tmp/"reviewed.jsonl"
        def propose():
            spec.write_text(json.dumps(plan),encoding="utf-8")
            return run(planner,[spec])
        first=propose()
        require(first["expected_task_ids"]==["inspect"],"Unexpected initial proposal")
        expected.write_text(json.dumps(first["expected_task_ids"]),encoding="utf-8")
        admitted=advance(previous,{"inspect":state("running",1)})
        check(previous,admitted)
        # Simulate an uncertain result, not real agent execution.
        body=b"synthetic externally reviewed result\n"
        row={"task_id":"inspect","attempt":1,"status":"uncertain","sha256":sha(body)}
        raw=(json.dumps(row,sort_keys=True)+"\n").encode("ascii")
        receipts.write_bytes(raw)
        receipt_hash=hashlib.sha256(raw).hexdigest()
        covered=run(checker,[receipts,"--expected",expected])
        require(covered["coverage"]["status"]=="MATCH" and covered["uncertain"]==1 and covered["accepted"]==0,
                "Full coverage is not acceptance")
        held=advance(admitted,{"inspect":state("uncertain",1,receipt_hash)})
        check(admitted,held)
        plan["remaining_budget"]=first["remaining_budget"];plan["uncertain"]=["inspect"]
        hold_plan=propose()
        require(hold_plan["expected_task_ids"]==[],"Uncertainty unexpectedly dispatched")
        bad=advance(held,{"inspect":state("running",2)})
        blocked=audit(held,bad)
        require(blocked["status"]=="HOLD","Unsafe retry not blocked")
        # Synthetic independent reviewer writes a separate reconciliation record.
        artifact=tmp/"verified.txt";artifact.write_bytes(body)
        reconciliation={"task_id":"inspect","attempt":1,"original_receipt_sha256":receipt_hash,
                        "review":"synthetic acceptance","artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest()}
        separate=tmp/"reconciliation.json"
        review_raw=json.dumps(reconciliation).encode("utf-8")
        trusted_review_hash=sha(review_raw)
        separate.write_bytes(review_raw)
        verified_plan,verified_digest=review_plan(plan,receipts,separate,artifact,task_id="inspect",attempt=1,
                   receipt_sha256=receipt_hash,review_sha256=trusted_review_hash)
        require(verified_digest==trusted_review_hash,"Separate review evidence failed verification")
        reconciled=advance(held,{"inspect":state("accepted",1,receipt_hash,verified_digest)})
        check(held,reconciled)
        require(receipts.read_bytes()==raw,"Original receipt changed")
        plan=verified_plan
        following=propose()
        require(following["expected_task_ids"]==["report"],"Expected successor not eligible")
    print(json.dumps({"synthetic":True,"proposed_first":first["expected_task_ids"],
                      "receipt_coverage":covered["coverage"],"accepted_before_reconciliation":covered["accepted"],
                      "held_proposal":hold_plan["expected_task_ids"],"unsafe_retry":blocked["status"],
                      "proposed_after_separate_reconciliation":following["expected_task_ids"],
                      "original_receipt_unchanged":True,"separate_review_bytes_verified":True,"authorization_granted":False},indent=2))

if __name__=="__main__":
    main()
