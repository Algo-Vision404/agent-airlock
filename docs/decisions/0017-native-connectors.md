# ADR-0017: Native REST connectors for Stripe and Zendesk

Status: accepted (Phase 4)

## Context
Stripe and Zendesk are REST APIs, not MCP servers. The gateway's pipeline (contracts, facts, dedupe, budgets, reconciliation) does not care how a tool is reached.

## Decision
- `RoutingConnector` sends `native:<name>[:<base url>]` endpoints to native connectors and everything else to the MCP upstream connector. Native tool definitions are versioned in code (`STRIPE_TOOLS`, `ZENDESK_TOOLS`, `OUTBOX_TOOL`). The registry's drift check hashes them like upstream definitions, so a code change to a definition quarantines the tool until a human accepts it.
- **Stripe** (checked against docs.stripe.com, API version pinned to `2026-11-18.endive`):
  - **Refund creation.** `POST /v1/refunds` with `payment_intent`, `amount`, `reason`, `metadata[airlock_action_id]`, and the action id as `Idempotency-Key`.
  - **Payment facts.** `GET /v1/payment_intents/{id}?expand[]=latest_charge` gives the captured and refunded amounts, the currency and the email.
  - **Lookup.** `GET /v1/refunds?payment_intent=` is used for reconciliation.
  - **Outcome classification:** 4xx means no refund was created. 5xx and 409 are ambiguous, so they become `unknown`. A refund with status `failed` or `canceled` moved no money. A refund that is `pending` or `requires_action` was created.
  - **Live-key guard.** Live keys (`sk_live_`, `rk_live_`) are refused unless `AIRLOCK_STRIPE_ALLOW_LIVE=yes` in production.
- **Zendesk** (checked against developer.zendesk.com):
  - **Ticket facts.** `GET /api/v2/tickets/{id}.json` and `GET /api/v2/users/{id}.json` give the ticket and the requester's email.
  - **Ticket update.** `PUT /api/v2/tickets/{id}.json` with `safe_update: true` and `updated_stamp`. A changed ticket returns 409, which is our version fence. The gateway fills the stamp from its own read; the agent cannot set it.
- **Failure phases.** Connection refused or a DNS failure is `before_send`. Anything after the request was written is `after_send`.

## Ownership is weaker than with the mocks (stated plainly)
Neither API says which account owns an object. Ownership rests on **per-tenant credentials**: Stripe and Zendesk answer 404 for another account's objects. As a check on configuration, the connectors report the credential's own account as `account`: Stripe through `GET /v1/account`, Zendesk through the subdomain. So a credential that points at the wrong account is caught. With Stripe Connect (one platform key for several accounts) this would not hold, and the `Stripe-Account` header would be needed. That is not built.

## Tested
- Against REST mocks that implement the documented behaviour: key replay including a saved 500, key expiry, metadata lookup, 409 on a stale stamp.
- End to end through the gateway.
- `test/live.test.ts` runs against real Stripe test mode and a Zendesk sandbox **only when credentials are set**. **It has not been run**: there are no credentials here.
