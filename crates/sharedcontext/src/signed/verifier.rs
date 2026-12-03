//! The one `Verifier` trait and the one `RejectReason` enum. `crate::work::verify` re-exports
//! both; the log's reject journal and the MCP errors use the same `snake_case` names.

use serde::{Deserialize, Serialize};

/// Why the log refused an event. Serialized as `snake_case` into the reject journal and MCP errors.
/// Grouped by the validation step that produces it.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    // 1. signature / envelope
    /// BIP-340 signature does not verify against `pubkey` over `id`.
    BadSignature,
    /// `id` is not the sha256 of the NIP-01 serialization.
    BadId,
    /// Not a JSON object with the seven NIP-01 fields in the right shape (extra fields included).
    Malformed,
    /// A required index tag is missing (`w`, `n`, `j`, `c`, `v`, or `p` on a handoff).
    MissingTag,
    /// A tag is malformed: name not one ASCII letter, empty value, `c` over 64 bytes, `w` without a dot.
    BadTag,
    /// `content` is not a compact JSON object with keys sorted bytewise at every level, or it spells
    /// an integer with a fraction/exponent, or it escapes non-ASCII.
    ContentNotCanonical,
    /// `created_at > received_at + 900 s`.
    FutureTimestamp,
    // 2. schema version and type
    UnsupportedSchemaMajor,
    UnknownType,
    WrongKind,
    BadPayload,
    /// `content` carries a top-level field its type does not define: unknown top-level fields are
    /// refused at the log; unknown tags stay ignored. The fold still ignores such a field in a log
    /// written by a newer minor.
    UnknownField,
    // 3. idempotency: an exact resend is never a reject (the log returns the existing id);
    /// a *different* event on a `(pubkey, client_id)` already used.
    Duplicate,
    // 4. actor
    UnknownActor,
    /// The registry entry's `expires_at` has passed at `received_at`.
    ActorExpired,
    /// `created_at < received_at − past_skew_s` for a key whose role the log's past bound covers
    /// (admission only, after idempotency, so an exact resend still gets its seq; never re-decided
    /// on replay). Not an envelope reason: the verifier cannot produce it.
    PastTimestamp,
    /// The key's token bucket is empty (events per minute).
    RateLimited,
    /// `project.policy_set` names a policy/registry the log cannot resolve, or the inline registry
    /// does not digest to `policy_ref`.
    PolicyUnresolved,
    RoleNotAllowed,
    // 5. project / node
    NodeNotFound,
    NodeClosed,
    DuplicateNode,
    ParentNotFound,
    DepthExceeded,
    ProjectMismatch,
    ProjectNotCreated,
    // 6. kind rules
    AlreadyClaimed,
    HandoffPending,
    LeaseLapsed,
    NoLiveClaim,
    NotClaimant,
    /// Total hold time since `claim.taken` would exceed `max_hold_s` (or the optional renewal count).
    MaxHold,
    LeaseTooLong,
    TooManyOpenClaims,
    NotClaimable,
    /// A gate (`approval` · `human_input` · `timer` · `external_run`) is open on the node.
    GateOpen,
    /// `gate.cleared{ref}` names no open gate.
    GateMismatch,
    ClaimMismatch,
    StaleExpiry,
    DoneRequiresEvidence,
    CloseRuleUnmet,
    HasLiveCovers,
    NotClosed,
    FieldNotOwned,
    InvalidValue,
    InvalidEdge,
    SplitNotPartition,
    Cycle,
    BodyTooLarge,
    WrongNodeKind,
    // 7. transition policy
    StaleFrom,
    NoPolicyRow,
    PolicyForbids,
    // 8. org model
    /// `claim.taken` while a covering budget with `hard_stop` is exhausted.
    BudgetExhausted,
    /// The agent's sponsor may not do this (authority = own grant ∩ sponsor's), or the agent
    /// has no registered human sponsor.
    SponsorNotAllowed,
    /// The actor's profile lifecycle is `paused` (for the policy's `org.paused_forbids`) or `retired`.
    ActorInactive,
    /// An approval gate has not met its quorum (`gate.cleared`), or an enrolment names no cleared
    /// `enrol_agent` gate (`actor.enrolled`).
    ApprovalRequired,
    // 9. multi-repo projects (sharedcontext/1.1)
    /// A write by an `adapter` key scoped to one repository (`Actor.repo`) on a node whose resolved
    /// repository is another one, or a `node.created{origin: adapter}` resolving to another one.
    /// Checked before `field_not_owned`. Detail `{key_repo, node_repo}`.
    RepoOutOfScope,
    // 10. the execution vocabulary (a sharedcontext/1 minor, behind the policy switch
    //     `execution.vocabulary`, off by default)
    /// An `attempt.started` with no `run.decided{assign}` of its run naming its step, round,
    /// signer and node. Detail `{run, step, round}`.
    NoDecision,
    /// A `run.decided` naming a step that is not in the plan in force, or not `main` for a run
    /// with no plan. Detail `{run, step, plan}`.
    UnknownStep,
    // 11. an outside evaluator (sharedcontext/1.2, only with the policy file's `evaluator`
    //     section)
    /// An evaluator's write outside its `evaluates` scope: a run stage, a fingerprint scheme or a
    /// node kind it may not report. Detail `{what, allowed, got}`.
    EvaluatorOutOfScope,
    /// On a node, the half of a run signed by another key than the one that opened its `run_id`
    /// (`system` too). Detail `{run_id, run_signer, signer}`.
    RunSignerMismatch,
    // 12. people from the directory (only with the policy's `org.directory_rules`)
    /// A `project.policy_set` or `project.profile_set` after which no usable steward is left: no
    /// steward key in the registry, unexpired, whose profile lets it sign `project.policy_set`.
    /// Detail `{type, stewards_before}`.
    LastSteward,
}

impl RejectReason {
    /// The `snake_case` name used in the reject journal, MCP errors and the negative fixtures.
    pub fn name(&self) -> String {
        serde_json::to_string(self).unwrap_or_default().trim_matches('"').to_string()
    }
    pub fn from_name(s: &str) -> Option<RejectReason> {
        serde_json::from_str(&format!("\"{}\"", s)).ok()
    }
    /// True for the reasons a stateless crypto/shape verifier can produce.
    pub fn is_envelope(&self) -> bool {
        matches!(
            self,
            RejectReason::BadSignature
                | RejectReason::BadId
                | RejectReason::Malformed
                | RejectReason::MissingTag
                | RejectReason::BadTag
                | RejectReason::ContentNotCanonical
                | RejectReason::FutureTimestamp
                | RejectReason::WrongKind
        )
    }
}

impl std::fmt::Display for RejectReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name())
    }
}

impl std::error::Error for RejectReason {}

/// Verifies a raw event before any other validation step. The raw JSON is passed so the
/// implementation can re-serialize per NIP-01 and check `id` and `sig` itself; `received_at` is the
/// log's receipt time (the only clock: `FutureTimestamp` is `created_at > received_at + 900`).
pub trait Verifier: Send + Sync {
    fn verify(&self, raw_event_json: &str, received_at: u64) -> Result<(), RejectReason>;
}
