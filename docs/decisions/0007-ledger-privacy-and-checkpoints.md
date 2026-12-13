# ADR-0007: Ledger privacy, erasure and checkpoints

Status: accepted (owner decisions, Q5)

## Decision

**Checkpoints.** Sign `{tenant, seq, hash, at}` with a non-exportable KMS asymmetric key. Write the signed record to write-once storage (S3 Object Lock, compliance mode) in a separate account. Neither the gateway account nor the database operator can delete or overwrite it. Events after the last checkpoint are less protected. The window equals the checkpoint interval and is documented.

**Personal data.** The ledger holds pseudonymous ids and, for each `pii` field, an HMAC-SHA256 commitment under a fresh random key per record and field. Plaintext and that key are stored together in a sidecar, encrypted under a per-subject data key that the KMS wraps. Erasure destroys the subject key. That makes the plaintext and the commitment key unrecoverable everywhere, including in backups. The hash chain stays valid.

**No guessable hashes in the ledger.** Unkeyed hashes of arguments are excluded. That covers the approval binding hash and the dedupe fingerprint, which are keyed HMACs held outside the ledger. Ledger events reference approvals by id.

## Consequences
- Verification before erasure can prove contents. After erasure it can prove only that the chain is intact and the commitments are unchanged.
- Each classified field needs a data subject. The tool definition declares which resource binding yields the primary subject.
- **Subject rules (decided):**
  1. The subject is resolved **server-side** from resource facts, never from agent arguments.
  2. One person has one pseudonym and one key. An email address and a provider customer id resolve to the same pseudonym through `subject_identifiers` (keyed HMAC of the normalized identifier).
  3. In v1 an email goes only to the ticket's customer. The recipient is not an argument. The schema has no `to` field, and the gateway fills it from the ticket requester. Any write with no resolvable subject is denied (`SUBJECT_UNRESOLVED`).
  4. A subject key is not destroyed while that person has any action in `pending_approval`, `authorized`, `dispatched`, `unknown`, `partial` or `compensating`. I also include `succeeded` compensable actions inside their compensation window, since compensation reads the stored result. The subject goes to `erasure_pending`, which denies new writes, until it drains.
- Unclassified free text (email bodies) is a risk. v1 treats email body and subject as `pii` by default, so they are committed and not stored in clear.
- KMS signature algorithm is to be confirmed against current KMS documentation in Phase 5.
- Local compose uses a software key and a local volume behind the same interfaces. It demonstrates the mechanism only.
