# ADR-0021: Named operators, and settling `unknown` from downstream evidence
Status: accepted (after Phase 5, ruling: "requires downstream evidence and writes a ledger event; no hand-written SQL")
## Context
The reconciler resolves an `unknown` action only with proof (ADR-0015). When it cannot, it flags a human.
Until now the runbook told that person to write SQL by hand, which was error-prone and recorded a name
nobody checked.
## Decision
- **Operators are registered approvers with the role `operator`.** They sign in with an ID token from
  the tenant's approver IdP, minted for the IdP's `operator_audience`. That audience differs from the
  approval login's, so a token for one is refused by the other; an IdP without an operator audience
  cannot sign in operators. Each operator token carries a `jti` and is used once. `operator_begin()`
  resolves the operator and spends the token inside the transaction that does the work, so a refused or
  rolled-back settlement does not spend it.
- **`settle <action-id> [--yes]`** reads only. It runs the tool's verifying read now.
  - Found: `succeeded`.
  - Not found, after the in-flight horizon, for a tool whose `non_execution_proof` declares that absence
    proves non-execution: `failed`.
  - Everything else is refused and the action stays `unknown`, with its budget held.
  - It never sends the action again; the same-key retry is left to the reconciler.
  - Without `--yes` it only shows the evidence.
- **One transaction.** It includes the operator check and token use, a re-check that the action is
  still `unknown` (a late response may have settled it), the state change with its proof, the budget
  commit or release, the result kept under the subject key, the closing of a parent compensation, and
  `action.reconciled` with `{outcome, proof, operator, attempts}`.
- **Where it runs.** The CLI runs inside the stack (`docker compose run … gateway`) with the gateway's
  configuration. The token comes from the environment or stdin, never from the command line.
## Consequences
- No path takes a person's word for an outcome. Evidence the tool cannot read keeps the action `unknown`.
  Examples are a provider dashboard, or a ticket audit trail after someone overwrote our change. Adding
  reads for such evidence, such as a Zendesk audit lookup, is an open item.
- **Trust boundary.** The CLI checks the token's signature, because the database cannot, and it runs with
  the gateway's database role. Whoever holds those credentials can call `operator_begin()` with any
  identity. Run the CLIs from a controlled host where operators do not hold the credentials themselves.
- The compensation CLI does not use this sign-in yet (next item).
## Tested
`test/settle.test.ts`:
- A refund the downstream has is settled `succeeded`, nothing is re-sent, the budget is committed,
  the ledger event names the operator, and the chain verifies.
- Absence within the horizon is refused, the budget stays held and the token is not spent.
- Absence after the horizon is settled `failed`, with the budget released.
- An unreachable downstream is refused.
- Also refused: an approver without the role, another tenant's operator, an approval-audience token,
  a replayed token, and actions that are not `unknown` or do not exist.

End to end on the compose stack: dry run, `--yes` and a wrong-audience token.
