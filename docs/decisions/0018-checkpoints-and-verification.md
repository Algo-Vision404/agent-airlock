# ADR-0018: Signed checkpoints and ledger verification
Status: accepted (Phase 5)
## Context
The per-tenant hash chain (ADR-0007) detects an edited row only if the verifier knows a hash it can trust.
Someone with database superuser can rewrite a row and recompute every later hash and the head. Mutable
projections (`actions`, `budget_*`) can also be edited to disagree with the ledger (T26).
## Decision
- **A separate signer process** (`src/checkpointer-main.ts`) with its own database role `airlock_signer`.
  That role can read `ledger_heads` and nothing else, so it cannot read payloads or change anything.
- **What it signs.** Every interval (10 s in compose) it signs each changed head: tenant, sequence,
  hash, time and key id, encoded as RFC 8785 JSON and signed with Ed25519.
- **No ledger event for a checkpoint.** Appending one would move the head the checkpointer just signed.
- **Storage.** In production the key is a non-exportable KMS key and checkpoints go to S3 Object Lock in a
  separate account (ADR-0007). In this build, `LocalSigner` and `FileCheckpointStore` (one JSONL file per
  tenant) are development stand-ins. The checkpointer refuses to start in production.
- **Verification CLI** (`pnpm verify`, or `docker compose run --rm verify`) runs as the read-only
  `airlock_verifier` role. Per tenant it:
  - recomputes the chain, including the canonical form of every payload;
  - checks every checkpoint's signature, and that the chain still has that hash at that sequence;
  - reports events newer than the last checkpoint (`unanchored_events`);
  - derives each action's state from its events and compares it with the `actions` row.
  Exit code 0 is clean, 1 is any problem, 2 is a configuration error.
## Consequences
- A superuser rewrite is detected for every event covered by a checkpoint stored outside their reach. The
  unanchored tail (up to one interval) is protected by the chain only.
- Projection checks are detective, not preventive (T26 stays partial).
- The verifier takes one public key. Rotating the checkpoint key breaks verification of older checkpoints
  until verification by `key_id` is built.
- Running it found a real bug: events written inside SQL functions (kill switch, tenant halt,
  `approval.granted`, `approval.rejected`, `approval.expired`) used `jsonb::text`, which is not canonical.
  Migration 006 adds `ledger_canonical(jsonb)` and redefines those functions. A property test checks it
  against the TypeScript JCS. The approvals suite now ends by verifying every chain. Rows written before
  006 still fail `payload_not_canonical`. There is no production data, so dev stacks were rebuilt.
## Tested
`test/operate.test.ts`:
- a clean ledger verifies;
- a superuser edit with a recomputed chain and head is caught by the checkpoint;
- deleted tail rows are caught;
- a checkpoint with a foreign signature is rejected;
- an edited `actions` row is caught;
- the signer role cannot read events.

`test/ledger.test.ts`: `ledger_canonical` equals JCS for 300 random payloads.
