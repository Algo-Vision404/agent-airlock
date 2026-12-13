# ADR-0003: Express `approval_required` with two Cedar actions

Status: proposed

## Context
Cedar returns only Allow or Deny. We need three outcomes.

## Decision
Evaluate each request against two Cedar actions:
- `Action::"invoke"`: the call may proceed after human approval.
- `Action::"invoke_unattended"`: the call may proceed with no approval.

| `invoke` | `invoke_unattended` | Decision |
|---|---|---|
| Allow | Allow | `permit` |
| Allow | Deny | `approval_required` |
| Deny | (any) | `deny` |

`forbid` policies must name both actions (use an action group `Action::"any_invoke"`), and a lint at policy load enforces it. Cedar evaluation errors, a missing schema, or a failed validation are `deny`.

## Consequences
- Tenants write ordinary Cedar. Default deny comes from Cedar itself.
- Two evaluations per call, in-process.
- The lint rule is a safety control. It gets its own tests.
- `policy_version` is the hash of the active policy set and schema, so it feeds the approval binding hash (see Q4).
