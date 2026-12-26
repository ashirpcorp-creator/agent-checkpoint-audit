import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from checkpoint_audit import audit

A="a"*64
B="b"*64
C="c"*64

def state(status="pending",attempt=0,evidence=None,reconciliation=None):
    return {"state":status,"attempt":attempt,"receipt_sha256":evidence,"reconciliation_sha256":reconciliation}

def digest(x):
    return hashlib.sha256(json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()

def pair(old,new):
    prev={"graph_sha256":A,"sequence":0,"previous_sha256":None,"tasks":{"t":old}}
    nxt={"graph_sha256":A,"sequence":1,"previous_sha256":digest(prev),"tasks":{"t":new}}
    return prev,nxt

class AuditTests(unittest.TestCase):
    def check(self,old,new,ok=True):
        prev,nxt=pair(old,new)
        r=audit(prev,nxt)
        self.assertEqual(r["status"],"MATCH" if ok else "HOLD")
        self.assertFalse(r["authorization_granted"])
        return r
    def test_initial_admission(self):
        self.check(state(),state("running",1))
    def test_acceptance(self):
        self.check(state("running",1),state("accepted",1,B))
    def test_retryable(self):
        self.check(state("running",1),state("retryable",1,B))
    def test_retry_once(self):
        self.check(state("retryable",1,B),state("running",2))
    def test_second_attempt_can_accept(self):
        self.check(state("running",2),state("accepted",2,B))
    def test_second_failure_terminal(self):
        self.check(state("running",2),state("terminal",2,B))
    def test_no_third_attempt(self):
        self.check(state("retryable",1,B),state("running",3),False)
    def test_no_retry_after_second(self):
        self.check(state("running",2),state("retryable",2,B),False)
    def test_no_skipped_admission(self):
        self.check(state(),state("accepted",1,B),False)
    def test_terminal_immutable(self):
        self.check(state("terminal",1,B),state("running",2),False)
    def test_accepted_immutable(self):
        self.check(state("accepted",1,B),state("accepted",1,C),False)
    def test_uncertain_hold(self):
        self.check(state("uncertain",1,B),state("running",2),False)
    def test_uncertain_marked(self):
        self.check(state("running",1),state("uncertain",1,B))
    def test_independent_reconciliation(self):
        self.check(state("uncertain",1,B),state("accepted",1,B,C))
    def test_terminal_reconciliation(self):
        self.check(state("uncertain",2,B),state("terminal",2,B,C))
    def test_missing_reconciliation(self):
        self.check(state("uncertain",1,B),state("accepted",1,B),False)
    def test_original_preserved(self):
        self.check(state("uncertain",1,B),state("accepted",1,A,C),False)
    def test_same_digest_not_separate(self):
        self.check(state("uncertain",1,B),state("accepted",1,B,B),False)
    def test_no_unrelated_reconciliation(self):
        self.check(state("running",1),state("accepted",1,B,C),False)
    def test_unchanged_snapshot(self):
        r=self.check(state("accepted",1,B),state("accepted",1,B))
        self.assertEqual(r["changed"],0)
    def test_wrong_graph(self):
        p,n=pair(state(),state("running",1));n["graph_sha256"]=C
        self.assertEqual(audit(p,n)["status"],"HOLD")
    def test_missing_task(self):
        p,n=pair(state(),state());n["tasks"]={}
        self.assertEqual(audit(p,n)["status"],"HOLD")
    def test_new_task(self):
        p,n=pair(state(),state());n["tasks"]["new"]=state()
        self.assertEqual(audit(p,n)["status"],"HOLD")
    def test_wrong_sequence_or_predecessor(self):
        for key,value in (("sequence",2),("sequence",True),("previous_sha256",C)):
            p,n=pair(state(),state());n[key]=value
            self.assertEqual(audit(p,n)["status"],"HOLD")
    def test_malformed_state(self):
        for bad in (state("pending",True),state("running",1,B),state("accepted",1,"x"),state("unknown",1),state("pending",1),state("uncertain",1,B,C)):
            self.check(state(),bad,False)
    def test_no_mutation(self):
        p,n=pair(state(),state("running",1));before=copy.deepcopy((p,n));audit(p,n)
        self.assertEqual((p,n),before)
    def test_cli_and_duplicate_keys(self):
        with tempfile.TemporaryDirectory() as d:
            p,n=pair(state(),state("running",1))
            a=Path(d)/"a.json";b=Path(d)/"b.json"
            a.write_text(json.dumps(p));b.write_text(json.dumps(n))
            cmd=[sys.executable,str(Path(__file__).with_name("checkpoint_audit.py")),str(a),str(b)]
            r=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(r.returncode,0)
            self.assertEqual(json.loads(r.stdout)["status"],"MATCH")
            b.write_text('{"tasks":{},"tasks":{}}')
            r=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(r.returncode,2)
