# Agent Checkpoint Audit

A model-independent, dependency-free checker for adjacent agent supervisor snapshots. It catches silent state rollback, task loss, unauthorized retry transitions and uncertain outcomes that were marked successful without a separate reconciliation reference. It never replays agent calls or starts a worker.

### Why another agent tool?

Large agent frameworks run tools, maintain memory and coordinate parallel workers. This checker does none of those; use it alongside a scheduler or local model supervisor to validate the **transition between two saved, independently reviewed checkpoints**. [Agent Workplan](https://github.com/ashirpcorp-creator/agent-workplan) proposes work in a current snapshot; [Local AI Receipt Check](https://github.com/ashirpcorp-creator/local-ai-receipt-check) validates receipt coverage and optionally artifact bytes. Checkpoint Audit catches invalid state changes between snapshots; it does not replace either tool.

## Quick start

Python 3.9+, standard library only.

```sh
python checkpoint_audit.py examples/before.json examples/after.json
python checkpoint_audit.py examples/before.json examples/unsafe.json
python -m unittest -v
```

The synthetic safe example preserves an uncertain receipt's hash and attaches a separate reconciliation hash; the unsafe example tries to dispatch the uncertain task again. Exit 0 means structural match, 1 means HOLD, 2 means unreadable/malformed JSON. A match does not prove permission, identity, actual execution or semantic quality.

### Three-tool interrupted-workflow walkthrough

```sh
python examples/demo_supervised_wave.py ../agent-workplan/agent_workplan.py ../local-ai-receipt-check/receipt_check.py
```

With trusted current sibling checkouts, this synthetic demonstration proposes a task, records admission and an uncertain receipt, verifies exact receipt coverage, holds the uncertainty in both planner and checkpoint checker, rejects unsafe retry, and permits the dependent task only after a separately simulated reconciliation. The checkpoint receipt hash covers the receipt record itself; the digest inside a receipt is an artifact reference, a distinct layer. Original receipt bytes remain unchanged. Before changing the planner state, the example reads back the exact independently pinned receipt and separate review bytes, verifies same task/attempt, explicit synthetic acceptance, and matches actual artifact bytes against both digests. A mismatch or absent review leaves the original plan held. This fixture intentionally tests an artifact whose digest was retained in the initial uncertain receipt; a different or unknown original digest requires a separately designed review policy, not automatic substitution. The helper is limited to trusted static synthetic fixture paths; it is not an OS sandbox or a reviewer identity system. No agent runs, permissions or real decisions are involved.

The default unit suite is self-contained. To additionally run the negative reconciliation fixtures through an independently reviewed local Workplan checkout, set `AGENT_WORKPLAN_TEST_PATH` explicitly to its `agent_workplan.py` and run `python -m unittest -v`. The test never fetches or installs a sibling. The three-tool demo command above also verifies actual coverage and the permitted successor.

## Snapshot format

There are exactly four fields: `graph_sha256` (lowercase 64 hex; trusted fixed task graph reference), `sequence` (integer 0..2^53-1), `previous_sha256` (null at sequence zero, otherwise lowercase 64 hex) and `tasks` (object keyed by stable, non-secret ASCII task IDs). Current sequence must equal previous + 1, task IDs and graph hash must be unchanged, and current predecessor digest must match the supplied previous snapshot. Digest is SHA-256 of canonical JSON using sorted object keys, ASCII escapes, compact separators and no newline. Use `checkpoint_audit.digest(snapshot)` or the `current_sha256` output. The supplied previous snapshot must be independently trusted; the CLI does not inspect older history. Empty task maps are permitted. MATCH with zero task rows does not establish that the intended task inventory was loaded or that any work completed; independently verify the expected graph and task count before accepting a baseline or chain anchor.

Each task contains exactly `state`, `attempt`, `receipt_sha256` and `reconciliation_sha256`. Pending has attempt 0; running has attempt 1 or 2; both have null evidence. Completed or uncertain attempts have an independently supplied receipt digest; only reconciliation of an uncertain result may add a separate reconciliation digest.

| Previous | Permitted next |
| --- | --- |
| pending | running attempt 1 |
| running | accepted, terminal, uncertain, or retryable (first attempt only), same attempt, receipt digest |
| retryable (attempt 1) | running attempt 2 |
| uncertain | accepted or terminal, same attempt, unchanged original receipt plus separate reconciliation digest |
| accepted / terminal | unchanged only |

All states may remain identical for an adjacent checkpoint. A second failure is terminal, and uncertainty cannot automatically become retryable or running. Explicit graph changes require a separately managed new baseline rather than rewriting the previous graph. No cancellation or dispatch is performed.

The checker accepts a maximum 20,000 tasks and 16 MB per JSON input, rejects duplicate JSON keys, reports offending non-secret task IDs and states, and does not print receipt or prompt contents.

## Audit a full bounded chain

```sh
python checkpoint_audit.py --chain examples/chain.json --anchor 517f0809a0de624aa9bd312503765f6fdbbee4fee7bc82b85caf90f1433358e8
```

The example's anchor is synthetic; in real work supply a digest independently retained by the authorized supervisor before the rest of the chain was produced. A chain is a JSON array of two to 256 adjacent snapshots, at most 200,000 aggregate task rows and 16 MB. Every transition must match in order. A failure returns HOLD and a 1-based failed transition index (0 for an invalid anchor/chain); previously validated transition count is diagnostic only, and no final state counts are returned. A completely matching chain returns final states and latest digest, not execution proof. A valid prefix is not acceptance of a broken chain. The two-file mode is unchanged.

## Optional independently pinned task inventory

Legacy checks compare snapshots to one another. If both omit the same task, a
structural MATCH does not detect that omission. To require an exact independently
reviewed inventory in addition to the existing checks, supply both new flags:

```sh
python checkpoint_audit.py examples/before.json examples/after.json --inventory examples/inventory.json --inventory-sha256 e31bc867b8478f36a41de7eee8ca9642d82d6935b47dc80b4eb1202fe9759b2c
python checkpoint_audit.py --chain examples/chain.json --anchor 517f0809a0de624aa9bd312503765f6fdbbee4fee7bc82b85caf90f1433358e8 --inventory examples/chain-inventory.json --inventory-sha256 f11141aa75f0ae4b131d2a05081a5196645d2afc2d8c34e45cd68c88ce57a6d0
```

The pair and chain examples use different synthetic task inventories and digests. Before reviewing the snapshots,
the supervisor independently establishes the intended graph digest and exact task
IDs and retains the SHA-256 of the inventory file's exact bytes separately.
The inventory JSON has exactly two fields: `graph_sha256` (lowercase 64 hex) and
`task_ids` (a nonempty list of at most 20,000 unique non-secret task IDs, using
the same ASCII ID rules as snapshots). The file is read once, bounded to
16,000,000 bytes, decoded as UTF-8, and rejects duplicate JSON keys. Reordering
task IDs leaves the expected set unchanged but changes the pinned file digest.

Both flags are required together. A missing, unreadable, oversized, malformed,
wrong-digest or invalid inventory, or a graph or task-ID-set mismatch, returns
HOLD (exit 1) with no unexpected task IDs or final state counts. Every chain
snapshot, including the anchor, must match the inventory. Inventory-file
admission failures occur before reading snapshots; a mismatch at the chain
anchor reports failed transition 0. Existing snapshot/anchor/transition
validation and chain bounds still apply. A successful strict check adds
`inventory_match: true` to the MATCH result. Omitting both flags leaves legacy
behavior and output unchanged, including intentional empty task maps.

The inventory is an independent input, not derived from or approved by a worker.
Its digest binds bytes, not identity or the actual completeness of the
supervisor's graph. A match does not prove execution, receipt authenticity,
semantic correctness, or authorization.

## Security and limitations

Checkpoint links are integrity comparisons, **not signatures**. A party that controls both snapshots can recompute them. Use a trusted immutable previous checkpoint and independent access controls, verify real receipts/artifacts and reconciliation records externally, and serialize writes using a manager lock or transaction. A match cannot prove that an external action was authorized or occurred. The tool checks supplied graph-hash and receipt-hash shape and consistency, not their underlying bytes or provenance. It never executes scripts, grants access, calls a model or mutates files. Do not store credentials, private prompts or personal data in task IDs. MIT licensed.
