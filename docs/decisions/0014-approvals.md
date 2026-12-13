# ADR-0014: Out-of-band approvals, dispatch after re-check

Status: accepted (Phase 3). Implements invariants 6 and 7 and ADR-0006.

## Flow
1. **Request.** The pipeline decides `approval_required`, either from policy or from a gateway floor (`differs_from_earlier`, `cross_task_resource`, `repeat`). It inserts the action as `pending_approval`, **reserves the budget**, and records an approval in the same transaction. The approval holds a keyed binding hash, the required role, an expiry, and a display snapshot encrypted under the subject key. The agent gets `decision: "approval_required"` with an `action_id` at once. The connection is not held. If the tool has no `approval_role`, nobody can approve it and the request is denied (`APPROVAL_UNSUPPORTED`).
2. **Announce** (optional, after commit, best effort). The tenant's Slack channel gets a message with the exact canonical arguments and Approve and Reject buttons.
3. **Decide.** This happens on the approver service, a separate process with its own database role (`airlock_approver`) that cannot read actions, budgets or the ledger. A human decides through one of:
   - **Web.** Log in with an ID token from a registered *approver* IdP (`approver_idps`, separate from initiator IdPs). That yields a 15-minute session (`HttpOnly`, `SameSite=Strict`, `__Host-`, `Secure`). The approval page shows the exact arguments. The decision form carries a CSRF token and requires the same Origin. The page sets CSP `default-src 'none'` and `no-store`.
   - **Slack.** The request must carry Slack's signature (HMAC-SHA256 over `v0:ts:body`, 5-minute window), and the clicking Slack user must map to an active approver.

   Both call `decide_approval()`. It runs as the owner and checks, under row locks: the approval is pending and unexpired, the action is still `pending_approval`, the approver is active and holds the role, and **the approver is not the task's initiator**. It compares IdP issuer and subject, and refuses if the initiator's identity is unknown. Approve moves the action to `authorized` with an `authorized_until`. Reject releases the budget.
4. **Dispatch** (`Dispatcher` in the gateway process). For each authorized action it re-checks the grant, the kill switch and tenant status, whether the approved tool version is still the active one (with a drift check), the live resource state, the preconditions, the per-call limit, the **current** policy, and the reservation. Then it recomputes the binding hash from live values and consumes the approval with a conditional update (`status = 'approved' AND binding_hash = $live AND expires_at > now()`), in the same transaction that moves the action to `dispatched`. Any mismatch denies the action (`APPROVAL_STALE` or the specific code), voids the approval, and releases the budget.
5. **Result.** A write's result is stored encrypted under the subject key. The agent reads it with `airlock_action_status`, which is read-only, rate limited, and scoped to its own tenant, agent and task.

## The gateway cannot approve its own requests
The runtime role needs `UPDATE (status)` on approvals to consume them, and the transition table allows `pending_approval → authorized`. A test found that this combination would let a compromised gateway approve its own request. Triggers now refuse both for `airlock_app`: it can only consume (`approved → consumed`) or void approvals, and cannot move an action out of `pending_approval`. Only `decide_approval()` can.

## Repeat
`airlock_request_repeat(action_id)` takes only an id. The original must be a succeeded write in the caller's own task. The arguments are decrypted from the stored original. The repeat becomes generation `n+1`, linked by `repeat_of`, and always needs approval. The approver sees the earlier action next to it. It gets its own idempotency key.

## Limits (stated plainly)
- **Web login has no nonce or PKCE.** It accepts a fresh ID token (at most 10 minutes old) posted to `/login`, as with OIDC `response_mode=form_post`. A stolen ID token can open a session until it expires. A full authorization-code flow is the production path.
- **Slack messages carry personal data** (customer email, arguments) to Slack. Tenants choose whether to configure a channel.
- **Slack's own security** decides who the clicking user is. A compromised Slack workspace admin can impersonate an approver who has a Slack mapping. Approvers without a Slack mapping can only use the web page.
- **The status tool's rate limit is per process.** N gateway processes allow N times the rate.
- **The dispatcher polls.** The default interval is 500 ms, so approved actions dispatch with up to that delay.
- **Approvers can still be deceived** by an accurately displayed but harmful request (T9). The page and the message show only server-derived data. The agent has no free-text field.
