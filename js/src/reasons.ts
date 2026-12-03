// The stable codes the service answers with. Only these reach a `SharedcontextRefused`: anything
// else a server sends (a message, echoed input, a token in an error body) becomes a generic code,
// so logging or serialising an error cannot print what the server sent. Each list is the Rust
// core's (test/reasons.test.mjs reads them from crates/sharedcontext/src and compares).

/** Why the log refused an event: `signed::RejectReason`, in its order, as `snake_case`. */
export const REJECT_REASONS = [
  // 1. signature and envelope
  "bad_signature",
  "bad_id",
  "malformed",
  "missing_tag",
  "bad_tag",
  "content_not_canonical",
  "future_timestamp",
  // 2. schema version and type
  "unsupported_schema_major",
  "unknown_type",
  "wrong_kind",
  "bad_payload",
  "unknown_field",
  // 3. idempotency
  "duplicate",
  // 4. actor
  "unknown_actor",
  "actor_expired",
  "past_timestamp",
  "rate_limited",
  "policy_unresolved",
  "role_not_allowed",
  // 5. project and node
  "node_not_found",
  "node_closed",
  "duplicate_node",
  "parent_not_found",
  "depth_exceeded",
  "project_mismatch",
  "project_not_created",
  // 6. kind rules
  "already_claimed",
  "handoff_pending",
  "lease_lapsed",
  "no_live_claim",
  "not_claimant",
  "max_hold",
  "lease_too_long",
  "too_many_open_claims",
  "not_claimable",
  "gate_open",
  "gate_mismatch",
  "claim_mismatch",
  "stale_expiry",
  "done_requires_evidence",
  "close_rule_unmet",
  "has_live_covers",
  "not_closed",
  "field_not_owned",
  "invalid_value",
  "invalid_edge",
  "split_not_partition",
  "cycle",
  "body_too_large",
  "wrong_node_kind",
  // 7. transition policy
  "stale_from",
  "no_policy_row",
  "policy_forbids",
  // 8. org model
  "budget_exhausted",
  "sponsor_not_allowed",
  "actor_inactive",
  "approval_required",
  // 9. multi-repo projects (1.1)
  "repo_out_of_scope",
  // 10. the execution vocabulary (1.5)
  "no_decision",
  "unknown_step",
  // 11. an outside evaluator
  "evaluator_out_of_scope",
  "run_signer_mismatch",
  // 12. people from the directory
  "last_steward",
] as const;

export type RejectReason = (typeof REJECT_REASONS)[number];

/** The reasons a stateless check of one event can give (`RejectReason::is_envelope`). */
export const ENVELOPE_REASONS = [
  "bad_signature",
  "bad_id",
  "malformed",
  "missing_tag",
  "bad_tag",
  "content_not_canonical",
  "future_timestamp",
  "wrong_kind",
] as const satisfies readonly RejectReason[];

export type EnvelopeReason = (typeof ENVELOPE_REASONS)[number];

/** The MCP tools' own refusals (a structured error result's `reason`, or `refused` for `changes`). */
export const TOOL_REASONS = [
  "bad_arguments",
  "bad_payload",
  "claim_not_found",
  "invalid_args",
  "missing_argument",
  "node_not_found",
  "project_not_created",
  "run_not_found",
  "unavailable",
  "unknown_field",
  "unknown_tool",
  "unsigned_write",
  "wrong_tool_for_type",
  // the change feed's refusals (changes.schema.json ChangesRefusal)
  "feed_off",
  "cursor_invalid",
  "cursor_ahead",
  "cursor_gone",
] as const;

/** The service's sign-in refusals: the `reason` of a 401 or 403 answer from `/mcp`. */
export const AUTH_REASONS = [
  "alg",
  "audience",
  "claims",
  "crit",
  "expired",
  "issuer",
  "jwks_unavailable",
  "lifetime",
  "malformed",
  "missing",
  "no_actor",
  "not_yet_valid",
  "org",
  "raw_key",
  "scope",
  "signature",
  "signer_not_caller",
  "unknown_credential",
  "unknown_kid",
] as const;

/** Every code a `SharedcontextRefused` may carry, besides the generic `refused` and `http_<status>`. */
export const KNOWN_REASONS: ReadonlySet<string> = new Set<string>([...REJECT_REASONS, ...TOOL_REASONS, ...AUTH_REASONS, "unauthorized", "forbidden"]);

/** `v` when it is one of `known`, else null. */
export function knownCode(v: unknown, known: ReadonlySet<string> = KNOWN_REASONS): string | null {
  return typeof v === "string" && known.has(v) ? v : null;
}
