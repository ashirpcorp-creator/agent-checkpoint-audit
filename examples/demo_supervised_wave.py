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
        row={"task_id":"inspect","attempt":1,"status":"uncertain","sha256":"b"*64}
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
        artifact=tmp/"verified.txt";artifact.write_bytes(b"synthetic externally reviewed result\n")
        reconciliation={"task_id":"inspect","original_receipt_sha256":receipt_hash,
                        "review":"synthetic acceptance","artifact_sha256":hashlib.sha256(artifact.read_bytes()).hexdigest()}
        separate=tmp/"reconciliation.json";separate.write_text(json.dumps(reconciliation),encoding="utf-8")
        reconciled=advance(held,{"inspect":state("accepted",1,receipt_hash,hashlib.sha256(separate.read_bytes()).hexdigest())})
        check(held,reconciled)
        require(receipts.read_bytes()==raw,"Original receipt changed")
        plan["uncertain"]=[];plan["accepted"]=["inspect"]
        following=propose()
        require(following["expected_task_ids"]==["report"],"Expected successor not eligible")
    print(json.dumps({"synthetic":True,"proposed_first":first["expected_task_ids"],
                      "receipt_coverage":covered["coverage"],"accepted_before_reconciliation":covered["accepted"],
                      "held_proposal":hold_plan["expected_task_ids"],"unsafe_retry":blocked["status"],
                      "proposed_after_separate_reconciliation":following["expected_task_ids"],
                      "original_receipt_unchanged":True,"authorization_granted":False},indent=2))

if __name__=="__main__":
    main()
