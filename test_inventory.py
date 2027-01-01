"""Strict inventory mode, using only independent synthetic fixtures."""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from test_checkpoint_audit import A, B, C, digest, state

SCRIPT = Path(__file__).with_name("checkpoint_audit.py")


def snapshots(ids=("t",)):
    p = {"graph_sha256": A, "sequence": 0, "previous_sha256": None,
         "tasks": {i: state() for i in ids}}
    n = copy.deepcopy(p)
    n["sequence"] = 1
    n["previous_sha256"] = digest(p)
    return p, n


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.p, self.n = snapshots()
        self.manifest = self.root / "inventory.json"
        self.write_inventory({"graph_sha256": A, "task_ids": ["t"]})

    def write_inventory(self, value):
        raw = json.dumps(value).encode("utf-8")
        self.write_raw(raw)

    def write_raw(self, raw):
        self.manifest.write_bytes(raw)
        self.pin = hashlib.sha256(raw).hexdigest()

    def flags(self):
        return ["--inventory", str(self.manifest), "--inventory-sha256", self.pin]

    def invoke(self, args, flags=None):
        r = subprocess.run([sys.executable, "-B", str(SCRIPT), *args,
                            *(self.flags() if flags is None else flags)],
                           capture_output=True, text=True)
        try:
            out = json.loads(r.stdout)
        except ValueError:
            out = {"stderr": r.stderr}
        return r.returncode, out

    def pair(self, flags=None):
        a, b = self.root / "before.json", self.root / "after.json"
        a.write_text(json.dumps(self.p), encoding="utf-8")
        b.write_text(json.dumps(self.n), encoding="utf-8")
        return self.invoke([str(a), str(b)], flags)

    def chain(self, items):
        f = self.root / "chain.json"
        f.write_text(json.dumps(items), encoding="utf-8")
        return self.invoke(["--chain", str(f), "--anchor", digest(items[0])])

    def assert_hold(self, result, reason):
        code, out = result
        self.assertEqual((code, out.get("status"), out.get("reason")),
                         (1, "HOLD", reason), out)
        self.assertFalse(out["authorization_granted"])
        self.assertNotIn("inventory_match", out)
        self.assertNotIn("states", out)

    def assert_match(self, result):
        code, out = result
        self.assertEqual((code, out.get("status")), (0, "MATCH"), out)
        self.assertIs(out["inventory_match"], True)
        self.assertFalse(out["authorization_granted"])

    def test_exact_inventory(self):
        self.assert_match(self.pair())

    def test_order_not_identity(self):
        self.p, self.n = snapshots(("t", "u"))
        self.write_inventory({"graph_sha256": A, "task_ids": ["u", "t"]})
        self.assert_match(self.pair())

    def test_empty_pair_not_complete_inventory(self):
        self.p, self.n = snapshots(())
        self.assert_hold(self.pair(), "INVENTORY_MISMATCH")

    def test_same_count_wrong_ids(self):
        self.p, self.n = snapshots(("other",))
        self.assert_hold(self.pair(), "INVENTORY_MISMATCH")

    def test_wrong_graph(self):
        self.write_inventory({"graph_sha256": B, "task_ids": ["t"]})
        self.assert_hold(self.pair(), "INVENTORY_MISMATCH")

    def test_extra_task(self):
        self.p, self.n = snapshots(("t", "u"))
        self.assert_hold(self.pair(), "INVENTORY_MISMATCH")

    def test_missing_file(self):
        self.manifest.unlink()
        self.assert_hold(self.pair(), "UNREADABLE_INVENTORY")

    def test_changed_manifest_bytes(self):
        self.manifest.write_bytes(self.manifest.read_bytes() + b" ")
        self.assert_hold(self.pair(), "INVENTORY_DIGEST_MISMATCH")

    def test_wrong_digest_format(self):
        self.pin = "not-a-digest"
        self.assert_hold(self.pair(), "INVENTORY_DIGEST_MISMATCH")

    def test_partial_flags(self):
        for flags in (["--inventory", str(self.manifest)], ["--inventory-sha256", self.pin]):
            with self.subTest(flags=flags):
                self.assert_hold(self.pair(flags), "INVENTORY_FLAGS_REQUIRED")

    def test_duplicate_keys(self):
        self.write_raw(b'{"graph_sha256":"' + A.encode() +
                       b'","task_ids":["t"],"task_ids":["t"]}')
        self.assert_hold(self.pair(), "UNREADABLE_INVENTORY")

    def test_malformed_json_and_utf8(self):
        for raw in (b"{", b"\xff"):
            with self.subTest(raw=raw):
                self.write_raw(raw)
                self.assert_hold(self.pair(), "UNREADABLE_INVENTORY")

    def test_invalid_inventory_schema(self):
        for value in (
            {"graph_sha256": A, "task_ids": []},
            {"graph_sha256": A, "task_ids": ["t", "t"]},
            {"graph_sha256": A, "task_ids": ["private name"]},
            {"graph_sha256": A, "task_ids": [True]},
            {"graph_sha256": A, "task_ids": "t"},
            {"graph_sha256": "x", "task_ids": ["t"]},
            {"graph_sha256": A, "task_ids": ["t"], "extra": "x"},
            {"graph_sha256": A, "task_ids": [f"t{i}" for i in range(20001)]},
        ):
            with self.subTest(value_type=type(value["task_ids"]).__name__):
                self.write_inventory(value)
                self.assert_hold(self.pair(), "INVALID_INVENTORY")

    def test_oversize_inventory(self):
        self.write_raw(b" " * 16_000_001)
        self.assert_hold(self.pair(), "UNREADABLE_INVENTORY")

    def test_chain_exact(self):
        self.assert_match(self.chain([self.p, self.n]))

    def test_chain_wrong_anchor_inventory(self):
        self.p, self.n = snapshots(())
        result = self.chain([self.p, self.n])
        self.assert_hold(result, "INVENTORY_MISMATCH")
        self.assertEqual(result[1]["failed_transition"], 0)

    def test_later_chain_snapshot_drops_task(self):
        last = copy.deepcopy(self.n)
        last["sequence"] = 2
        last["previous_sha256"] = digest(self.n)
        last["tasks"] = {}
        result = self.chain([self.p, self.n, last])
        self.assert_hold(result, "INVENTORY_MISMATCH")
        self.assertEqual(result[1]["failed_transition"], 2)
        self.assertEqual(result[1]["validated_transitions"], 1)

    def test_legacy_empty_pair_unchanged(self):
        self.p, self.n = snapshots(())
        code, out = self.pair([])
        self.assertEqual(code, 0)
        self.assertEqual(out["status"], "MATCH")
        self.assertEqual(out["changed"], 0)
        self.assertFalse(out["authorization_granted"])
        self.assertNotIn("inventory_match", out)

    def test_no_input_changes_and_no_id_disclosure(self):
        self.p, self.n = snapshots(("unexpected_id",))
        before = self.manifest.read_bytes()
        result = self.pair()
        self.assert_hold(result, "INVENTORY_MISMATCH")
        self.assertNotIn("unexpected_id", json.dumps(result[1]))
        self.assertEqual(self.manifest.read_bytes(), before)
        self.assertEqual(json.loads((self.root / "before.json").read_bytes()), self.p)
        self.assertEqual(json.loads((self.root / "after.json").read_bytes()), self.n)


if __name__ == "__main__":
    unittest.main()
