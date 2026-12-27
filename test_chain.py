import copy
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from checkpoint_audit import audit_chain
from test_checkpoint_audit import state,pair,digest,A,B,C

def next_snapshot(previous,new):
    x=copy.deepcopy(previous)
    x["sequence"]+=1
    x["previous_sha256"]=digest(previous)
    x["tasks"]["t"]=new
    return x

def example():
    p,n=pair(state(),state("running",1))
    u=next_snapshot(n,state("uncertain",1,B))
    a=next_snapshot(u,state("accepted",1,B,C))
    return [p,n,u,a]

class ChainTests(unittest.TestCase):
    def test_complete_chain(self):
        chain=example();r=audit_chain(chain,digest(chain[0]))
        self.assertEqual(r["status"],"MATCH")
        self.assertEqual(r["validated_transitions"],3)
        self.assertEqual(r["states"]["accepted"],1)
        self.assertFalse(r["authorization_granted"])
    def test_external_anchor_required(self):
        chain=example();r=audit_chain(chain,A)
        self.assertEqual(r["status"],"HOLD")
        self.assertNotIn("states",r)
    def test_missing_middle(self):
        chain=example();chain.pop(1)
        r=audit_chain(chain,digest(chain[0]))
        self.assertEqual(r["status"],"HOLD");self.assertEqual(r["failed_transition"],1)
    def test_rehashed_illegal_transition(self):
        chain=example();chain[3]=next_snapshot(chain[2],state("running",2))
        r=audit_chain(chain,digest(chain[0]))
        self.assertEqual(r["status"],"HOLD");self.assertEqual(r["failed_transition"],3)
        self.assertNotIn("states",r)
    def test_graph_drift_even_rehashed(self):
        chain=example();chain[2]["graph_sha256"]=C
        chain[3]=next_snapshot(chain[2],state("accepted",1,B,C))
        r=audit_chain(chain,digest(chain[0]));self.assertEqual(r["failed_transition"],2)
    def test_chain_bounds(self):
        for chain in ([],[example()[0]],example()*65,{"a":1}):
            self.assertEqual(audit_chain(chain,A)["status"],"HOLD")
    def test_invalid_snapshot(self):
        c=example();c[0]["tasks"]["t"]["attempt"]=True
        self.assertEqual(audit_chain(c,digest(c[0]))["status"],"HOLD")
    def test_no_mutation(self):
        c=example();before=copy.deepcopy(c);audit_chain(c,digest(c[0]));self.assertEqual(c,before)
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            c=example();p=Path(d)/"chain.json";p.write_text(json.dumps(c),encoding="utf-8")
            cmd=[sys.executable,str(Path(__file__).with_name("checkpoint_audit.py")),"--chain",str(p),"--anchor",digest(c[0])]
            r=subprocess.run(cmd,capture_output=True,text=True)
            self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)["status"],"MATCH")
            r=subprocess.run(cmd[:-2],capture_output=True,text=True)
            self.assertEqual(r.returncode,2)
    def test_chain_wrong_anchor_format(self):
        c=example();self.assertEqual(audit_chain(c,None)["status"],"HOLD")
