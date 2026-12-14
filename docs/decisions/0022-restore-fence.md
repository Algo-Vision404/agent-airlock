# ADR-0022: Restore fence and restore reconciliation
Status: accepted (ruling: "after any restore, writes stay disabled until it has run, because lost records can mean repeated refunds")
## Context
After a restore to an earlier point, or a failover that lost commits, actions taken after the restore point
really happened downstream, but the database has no record of them. Dedupe and the approval floors cannot
see them, so the same refund could be sent again.
## Decision
**Two detectors raise a fence in the database (`write_fence`).**
1. **Cluster identity.** `write_fence` holds the Postgres system identifier and timeline the database last
   trusted. `write_fence_check()` compares them with the live values on every downstream-writing path, so
   this detector has no window. A point-in-time restore, a promoted replica, or a restore into another
   cluster changes them.
2. **External checkpoints.** The gateway checks before it serves, then every 30 s. A signed checkpoint for
   a sequence the chain does not have, or with a different hash, fences writes. This catches a logical
   restore into the same cluster, unless the lost window is shorter than the checkpoint interval (10 s in
   compose).

**What the fence stops, and what it doesn't.**
- Refused with `WRITES_FENCED`: agent writes (an early answer comes with the target lookup, and the intent
  transaction checks again with authority), and compensation.
- Paused: the dispatcher does nothing, and approvals do not expire meanwhile. The outbox sends nothing.
  The reconciler makes no same-key retries; verifying reads still settle things.
- Still allowed: reads.
- No row lock is taken on the fence row. A lock there would serialize every write of every tenant (measured).
  A write that passed the check just before the fence is recorded, so it is not a lost action, and the
  horizon wait below covers its downstream effect.

**Restore reconciliation** (`restore-reconcile [--since T] [--yes]`) is run by a platform operator: the
`operator` role in the `_system` tenant, signed in with a single-use operator token (ADR-0021). It is
refused until the fence is up, the in-flight horizon has passed since then, and every effect list is
complete. Then, in one transaction:
- **Listing.** For each tool whose contract can list its effects since a time (`listEffects`: refunds
  through `refund_list` on the mock and on Stripe, `created[gte]`), and for each tenant, it lists the
  effects.
- **Matching.** Each effect is matched by the action id it carries:
  - open here: settled `succeeded` (`restore_downstream_found`), with the approval consumed and the
    budget committed;
  - closed here without effect: flagged for a person;
  - missing here: recorded as a recovered `succeeded` action of the system agent `_restore`, on its
    resource. Any later write on that resource from a real task then needs approval (cross-task floor).
    Live facts already reflect the refund.
- **Closing.** Every remaining open approval is voided, and its action becomes `denied` with `RESTORED`
  and its budget released. Every unsent email becomes `unknown`, flagged for a person.
- **Acknowledging.** Each chain whose checkpoints are ahead gets a `ledger.restored` event naming the lost
  checkpoint and the operator. Verification and the fence then treat earlier mismatching checkpoints, up to
  that one, as an acknowledged lost branch. Checkpoints signed after it get no such allowance.
- **Opening.** The live cluster identity is trusted, the fence opens, and `system.restore_reconciled` is
  written to the `_system` ledger.
## Consequences and limits
- **Not enumerable in v1.** Tools that cannot list their effects are reported, not reconciled: ticket
  updates (reversible field updates under a version fence), and email, which has no provider. Their open
  approvals are closed conservatively.
- **Recovered actions are coarse.** They have no task, agent, arguments or subject; those were in the lost
  window. The `writes_have_identity` constraint makes one exception for them only. They hold no dedupe
  slot and are not charged to agent or tenant budgets.
- **Effects without our id.** An effect that carries no Airlock action id is reported as `foreign`.
- **Prerequisites.**
  - The migration owner must be allowed to call `pg_control_system()` and `pg_control_checkpoint()` (a
    superuser here).
  - The gateway needs read access to checkpoint storage.
- **Trust.** An acknowledgement can be written by whoever holds the gateway's database credentials, or by
  a superuser. Verification reports every acknowledgement with its operator, so a fake one is visible, not
  silent.
## Tested
`test/restore.test.ts`, and end to end on the compose stack (dry run, horizon wait, apply, then writes
resume, then verify).
- **Cluster change:** writes and the dispatcher are refused while reads work; the fence persists; apply is
  refused before the horizon has passed, and refused for a tenant operator.
- **Apply:** the approved refund that happened is settled and not re-sent; the lost refund is recovered,
  and the same refund again needs approval; the pending approval is closed; the chains verify.
- **Checkpoint detector:** writes are fenced; reconciliation acknowledges the lost branch; verify passes
  and names the operator; the fence stays open; a mismatch signed later is caught again.
