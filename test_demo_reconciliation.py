import copy,hashlib,json,tempfile,unittest
from pathlib import Path
import importlib.util,os
planner_path=os.environ.get("AGENT_WORKPLAN_TEST_PATH")
if planner_path:
    spec=importlib.util.spec_from_file_location("trusted_demo_planner",Path(planner_path).resolve(strict=True))
    module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    plan=module.plan
else:plan=None
from examples.demo_supervised_wave import review_plan
def sha(data):return hashlib.sha256(data).hexdigest()
class ReviewTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        p=Path(self.tmp.name);self.receipt=p/"r.jsonl";self.review=p/"review.json";self.artifact=p/"a.txt"
        body=b"synthetic result"
        self.artifact.write_bytes(body)
        self.row={"task_id":"inspect","attempt":1,"status":"uncertain","sha256":sha(body)}
        self.raw=json.dumps(self.row).encode("utf-8")+b"\n";self.receipt.write_bytes(self.raw)
        self.review_record={"task_id":"inspect","attempt":1,"original_receipt_sha256":sha(self.raw),"review":"synthetic acceptance","artifact_sha256":sha(body)}
        self.write_review()
        self.spec={"tasks":[{"id":"inspect","depends_on":[],"requires":["text"],"cost":1},{"id":"report","depends_on":["inspect"],"requires":["text"],"cost":1}],"workers":[{"id":"local","capabilities":["text"],"slots":1}],"accepted":[],"terminal":[],"running":{},"uncertain":["inspect"],"remaining_budget":1}
        self.original=copy.deepcopy(self.spec)
    def write_review(self):
        raw=json.dumps(self.review_record).encode("utf-8")
        self.review.write_bytes(raw)
        self.review_hash=sha(raw)
    def result(self):
        return review_plan(self.spec,self.receipt,self.review,self.artifact,task_id="inspect",attempt=1,receipt_sha256=sha(self.raw),review_sha256=self.review_hash)
    def held(self):
        s,d=self.result();self.assertIsNone(d);self.assertEqual(s,self.original);self.assertEqual(self.spec,self.original)
        if plan:self.assertEqual(plan(s)["expected_task_ids"],[])
    def test_valid_review_unlocks_report_only(self):
        s,d=self.result();self.assertEqual(d,self.review_hash);self.assertEqual(s["accepted"],["inspect"]);self.assertEqual(s["uncertain"],[]);self.assertEqual(self.spec,self.original);self.assertEqual(self.receipt.read_bytes(),self.raw)
        if plan:self.assertEqual(plan(s)["expected_task_ids"],["report"])
    def test_other_task_pinned_review(self):
        self.review_record["task_id"]="other";self.write_review();self.held()
    def test_other_attempt_pinned_review(self):
        self.review_record["attempt"]=2;self.write_review();self.held()
    def test_missing_artifact(self):
        self.artifact.unlink();self.held()
    def test_changed_artifact(self):
        self.artifact.write_bytes(b"replacement");self.held()
    def test_missing_review(self):
        self.review.unlink();self.held()
    def test_changed_receipt(self):
        self.receipt.write_bytes(self.raw+b" ");self.held()
    def test_review_not_acceptance(self):
        self.review_record["review"]="synthetic refusal";self.write_review();self.held()
    def test_pinned_review_bytes_mismatch(self):
        self.review.write_bytes(self.review.read_bytes()+b" ");self.held()
    def test_artifact_does_not_match_original_receipt_even_if_review_matches(self):
        later=b"changed result";self.artifact.write_bytes(later);self.review_record["artifact_sha256"]=sha(later);self.write_review();self.held()
    def test_wrong_original_digest(self):
        self.review_record["original_receipt_sha256"]="a"*64;self.write_review();self.held()
    def test_duplicate_review_key(self):
        raw=self.review.read_bytes().rstrip(b"}")+b',"attempt":1}';self.review.write_bytes(raw);self.review_hash=sha(raw);self.held()
if __name__=="__main__":unittest.main()
