"""Exact inventory admission limits and library paths for the private candidate."""
import copy
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from checkpoint_audit import audit, audit_chain, read_inventory
from test_checkpoint_audit import A, B, digest, state
from test_inventory import snapshots

SCRIPT = Path(__file__).with_name("checkpoint_audit.py")
# Literal public contract limits, not imported constants.
MAX_IDS = 20_000
BYTE_LIMIT = 16_000_000


class InventoryBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.path = self.root / "inventory.json"

    def pin(self, raw):
        self.path.write_bytes(raw)
        self.assertEqual(self.path.stat().st_size, len(raw))
        return hashlib.sha256(raw).hexdigest()

    def inventory_bytes(self, ids):
        return json.dumps({"graph_sha256": A, "task_ids": ids},
                          separators=(",", ":")).encode("ascii")

    def flags(self, pin):
        return ["--inventory", str(self.path), "--inventory-sha256", pin]

    def run_cli(self, args):
        run = subprocess.run([sys.executable, "-B", str(SCRIPT), *args],
                             capture_output=True, text=True, timeout=30)
        self.assertEqual(run.stderr, "")
        return run.returncode, json.loads(run.stdout)

    def pair_args(self, pair):
        a, b = self.root / "previous.json", self.root / "current.json"
        a.write_text(json.dumps(pair[0]), encoding="utf-8")
        b.write_text(json.dumps(pair[1]), encoding="utf-8")
        return [str(a), str(b)]

    def chain_args(self, chain):
        path = self.root / "chain.json"
        path.write_text(json.dumps(chain), encoding="utf-8")
        return ["--chain", str(path), "--anchor", digest(chain[0])]

    def assert_strict_match(self, out):
        self.assertEqual(out["status"], "MATCH")
        self.assertIs(out["inventory_match"], True)
        self.assertIs(out["authorization_granted"], False)

    def assert_hold(self, out, reason):
        self.assertEqual((out["status"], out["reason"]), ("HOLD", reason))
        self.assertIs(out["authorization_granted"], False)
        self.assertNotIn("inventory_match", out)
        self.assertNotIn("states", out)

    def test_accept_20000_unique_ids_direct_adjacent_chain_and_cli(self):
        ids = [f"task-{i:05d}" for i in range(MAX_IDS)]
        pin = self.pin(self.inventory_bytes(ids))
        inventory, reason = read_inventory(self.path, pin)
        self.assertIsNone(reason)
        self.assertEqual(inventory, (A, frozenset(ids)))
        p, n = snapshots(tuple(ids))
        adjacent = audit(p, n, _inventory=inventory)
        self.assert_strict_match(adjacent)
        self.assertEqual(adjacent["states"]["pending"], 20_000)
        chain = audit_chain([p, n], digest(p), _inventory=inventory)
        self.assert_strict_match(chain)
        self.assertEqual(chain["validated_transitions"], 1)
        self.assertEqual(chain["states"]["pending"], 20_000)
        code, out = self.run_cli(self.pair_args((p, n)) + self.flags(pin))
        self.assertEqual(code, 0)
        self.assert_strict_match(out)
        self.assertEqual(out["states"]["pending"], 20_000)

    def test_reject_20001_unique_ids_direct_and_cli(self):
        ids = [f"task-{i:05d}" for i in range(MAX_IDS + 1)]
        pin = self.pin(self.inventory_bytes(ids))
        self.assertEqual(read_inventory(self.path, pin), (None, "INVALID_INVENTORY"))
        code, out = self.run_cli(self.pair_args(snapshots()) + self.flags(pin))
        self.assertEqual(code, 1)
        self.assert_hold(out, "INVALID_INVENTORY")

    def test_exact_16000000_bytes_valid_json_and_correct_pin(self):
        raw = self.inventory_bytes(["t"])
        raw += b" " * (BYTE_LIMIT - len(raw))  # JSON permits trailing whitespace.
        self.assertEqual(len(raw), 16_000_000)
        pin = self.pin(raw)
        self.assertEqual(read_inventory(self.path, pin), ((A, frozenset({"t"})), None))
        code, out = self.run_cli(self.pair_args(snapshots()) + self.flags(pin))
        self.assertEqual(code, 0)
        self.assert_strict_match(out)

    def test_valid_json_and_correct_pin_one_byte_over_is_rejected(self):
        raw = self.inventory_bytes(["t"])
        raw += b" " * (BYTE_LIMIT + 1 - len(raw))
        self.assertEqual(len(raw), 16_000_001)
        pin = self.pin(raw)
        self.assertEqual(read_inventory(self.path, pin), (None, "UNREADABLE_INVENTORY"))
        code, out = self.run_cli(self.pair_args(snapshots()) + self.flags(pin))
        self.assertEqual(code, 1)
        self.assert_hold(out, "UNREADABLE_INVENTORY")

    def test_direct_read_inventory_wrong_pin_and_duplicate_ids(self):
        pin = self.pin(self.inventory_bytes(["t"]))
        self.path.write_bytes(self.path.read_bytes() + b" ")
        self.assertEqual(read_inventory(self.path, pin), (None, "INVENTORY_DIGEST_MISMATCH"))
        pin = self.pin(self.inventory_bytes(["t", "t"]))
        self.assertEqual(read_inventory(self.path, pin), (None, "INVALID_INVENTORY"))

    def test_library_wrong_inventory_in_both_modes_and_later_chain(self):
        pin = self.pin(self.inventory_bytes(["t"]))
        inventory, reason = read_inventory(self.path, pin)
        self.assertIsNone(reason)
        p, n = snapshots(("other",))
        self.assert_hold(audit(p, n, _inventory=inventory), "INVENTORY_MISMATCH")
        out = audit_chain([p, n], digest(p), _inventory=inventory)
        self.assert_hold(out, "INVENTORY_MISMATCH")
        self.assertEqual(out["failed_transition"], 0)
        p, n = snapshots()
        last = copy.deepcopy(n)
        last["sequence"] = 2
        last["previous_sha256"] = digest(n)
        last["tasks"] = {}
        out = audit_chain([p, n, last], digest(p), _inventory=inventory)
        self.assert_hold(out, "INVENTORY_MISMATCH")
        self.assertEqual((out["failed_transition"], out["validated_transitions"]), (2, 1))

    def test_chain_partial_flags_in_both_orders(self):
        pin = self.pin(self.inventory_bytes(["t"]))
        chain = self.chain_args(list(snapshots()))
        for flags in (["--inventory", str(self.path)], ["--inventory-sha256", pin]):
            with self.subTest(flags=flags):
                code, out = self.run_cli(chain + flags)
                self.assertEqual(code, 1)
                self.assert_hold(out, "INVENTORY_FLAGS_REQUIRED")

    def test_legacy_library_and_chain_cli_empty_inventory_semantics(self):
        p, n = snapshots(())
        expected = {"pending": 0, "running": 0, "retryable": 0,
                    "uncertain": 0, "accepted": 0, "terminal": 0}
        self.assertEqual(audit(p, n), {"status": "MATCH", "changed": 0,
            "states": expected, "current_sha256": digest(n), "authorization_granted": False})
        wanted = {"status": "MATCH", "validated_transitions": 1, "states": expected,
                  "current_sha256": digest(n), "authorization_granted": False}
        self.assertEqual(audit_chain([p, n], digest(p)), wanted)
        code, out = self.run_cli(self.chain_args([p, n]))
        self.assertEqual((code, out), (0, wanted))

    def test_invalid_transition_not_overridden_by_strict_inventory(self):
        pin = self.pin(self.inventory_bytes(["t"]))
        inventory, reason = read_inventory(self.path, pin)
        self.assertIsNone(reason)
        p, n = snapshots()
        n["tasks"]["t"] = state("accepted", 1, B)  # pending -> accepted is forbidden.
        self.assert_hold(audit(p, n, _inventory=inventory), "DISALLOWED_TRANSITION")
        out = audit_chain([p, n], digest(p), _inventory=inventory)
        self.assert_hold(out, "DISALLOWED_TRANSITION")
        self.assertEqual((out["failed_transition"], out["validated_transitions"]), (1, 0))
        for args in (self.pair_args((p, n)), self.chain_args([p, n])):
            with self.subTest(args=args):
                code, out = self.run_cli(args + self.flags(pin))
                self.assertEqual(code, 1)
                self.assert_hold(out, "DISALLOWED_TRANSITION")


if __name__ == "__main__":
    unittest.main()
