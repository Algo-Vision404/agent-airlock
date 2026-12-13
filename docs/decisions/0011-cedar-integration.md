# ADR-0011: Cedar integration details

Status: accepted (Phase 2). Implements ADR-0003.

## Findings that shaped it (tested against @cedar-policy/cedar-wasm 4.15.0)
1. **Cedar skips a policy whose condition errors.** In an experiment, a `forbid` that hit a missing attribute was skipped, and the request was **allowed**. Plain Cedar therefore fails open for erroring forbids.
2. **`validate` reports policy errors under `type: "success"`**, in `validationErrors`. A loader that checks only `type` accepts invalid policies.
3. Parsing on every call costs about 1.2 ms per evaluation. The preparsed path (`preparseSchema`, `preparsePolicySet`, `statefulIsAuthorized`) costs about 0.37 ms.

## Decision
- **Any evaluation error denies** (`POLICY_ERROR`), whatever Cedar's decision says. That includes `diagnostics.errors` being non-empty, a `failure` answer and a thrown exception. Test: an overflowing `forbid` that validates strictly but errors at run time denies, where plain Cedar would allow.
- **Activation** (`admin.activatePolicy`, owner role, ledgered) requires the policy set to parse, have zero `validationErrors` under strict validation, contain no templates, and pass the `forbid` lint (ADR-0003). Every `forbid` must apply to all actions or to `action in Airlock::Action::"any_invoke"`.
- **The schema is generated from the tool contracts.** Each contract declares which arguments and facts Cedar sees and their types. Two contracts declaring the same name with different types stop startup. Every attribute is optional, so strict validation forces policies to test with `has`.
- **`policy_version` = sha256(schema ‖ policy text).** At evaluation the stored text is re-hashed and must equal the stored version, so an in-place edit of the row denies everything until the policy is re-activated.
- **Code floors run before Cedar and cannot be relaxed by it.** They are: tool in grant, resource owned by tenant, subject resolvable, preconditions against live facts, per-call money limit from the grant, budget, dedupe and approval floors.
- No active policy means `POLICY_UNAVAILABLE`. Default deny also comes from Cedar itself.

## Consequences
- Tenants write ordinary Cedar against `Airlock::Agent`, `Airlock::Tool`, `context.args`, `context.resource`.
- A policy that is correct but over-broad is still bounded by the code floors.
- Because the version covers the schema, adding a field to any contract changes every tenant's policy version, and open approvals are invalidated (ADR-0006). That is blunt and safe. Contract changes are deployments, so this is visible.
