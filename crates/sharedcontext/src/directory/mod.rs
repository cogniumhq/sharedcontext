//! The directory port of the org model.
//!
//! The directory, an identity service outside sharedcontext, is the system of record for
//! membership: orgs, teams and members, where a member is a person or an agent with exactly one
//! human sponsor. Sharedcontext **reads** it and never writes back: the directory's facts that
//! decisions depend on (org, teams, member id, lifecycle, sponsor) enter the log as steward-signed
//! `project.profile_set` events, so every decision is replayable from the log alone.
//!
//! - [`Directory`]: the port: `members(org)`, an org's member listing, the read sharedcontext
//!   makes; and `memberships(user)`, a user's memberships, which an implementation may offer
//!   (sharedcontext does not call it).
//! - [`StaticDirectory`]: an in-memory implementation (fixtures, tests, a directory exported to JSON).
//! - `http::HttpDirectory` (feature `directory-http`): the generic client, for any directory that
//!   serves the open contract `sharedcontext-directory/1` ([`docs/directory-http.md`](https://github.com/cogniumhq/sharedcontext/blob/main/crates/sharedcontext/docs/directory-http.md)). A client for
//!   another protocol implements [`Directory`] outside this crate.
//! - [`reconcile()`]: compare the directory with the log's profiles and registry and draft the
//!   steward events (profile updates; an agent paused when its sponsor leaves, loses a human role
//!   or changes; a member gone from the directory retired). Drafts are unsigned: a steward (or a
//!   screen acting for one) signs them.
//! - [`sponsor_active_disagreements`]: the agents whose sponsor-active flag, as the directory
//!   reports it, disagrees with the sponsor's own entry (drift, never a draft).
//! - [`reconcile_with`] closes reconcile's three gaps and reports orphan keys;
//!   [`roles::registry_drafts`] drafts the registry changes of the role map;
//!   [`door::MemberView`] is the door's per-write check on a person's key; an
//!   org-scoped member-read credential (the client's concern) reads the listing;
//!   [`window`] lists what a stopped person or steward key signed between the directory's change
//!   and the log's stop.
//! - [`enrolment`]: the `actor.enrolled` payload and the `enrol_agent` gate ref for a directory agent.
//!
//! The ticket service runs the reconcile on a timer (`sharedcontext-service`, module
//! `directory`) and hands the drafts to a pluggable signer.

pub mod door;
pub mod enrolment;
#[cfg(feature = "directory-http")]
pub mod http;
pub mod model;
pub mod reconcile;
pub mod roles;
pub mod window;

pub use door::{DoorRefusal, MemberView};
pub use model::{DirectoryError, DirectoryMember, MemberKey, Membership, CUSTODY_DIRECTORY, CUSTODY_SELF};
pub use reconcile::{reconcile, reconcile_with, sponsor_active_disagreements, Draft, DraftKind, ReconcileOptions, Reconciled};
pub use roles::{registry_drafts, RoleDrafts, RoleReport};
pub use window::{ActiveMark, Quorum, Window, WindowEvent, WindowStart};

/// The directory port: the member listing sharedcontext reads ([`members`](Directory::members)),
/// and a user's memberships ([`memberships`](Directory::memberships)), which an implementation may
/// offer but sharedcontext does not call (the default refuses it, [`DirectoryError::Unsupported`]).
///
/// **Contract** for an implementation (the service's directory loop relies on it):
/// - [`members`](Directory::members) returns the org's **complete** listing, every page read, or
///   an error; never a partial list. The reconcile reads a member missing from a listing as gone
///   from the org and drafts its retirement; on an error the pass drafts nothing.
/// - Each member carries its kind (`person` · `agent`), org role, lifecycle, teams and keys, and an
///   agent its sponsoring member ([`DirectoryMember`]); a client maps its own wire values onto
///   these, and onto [`CUSTODY_SELF`] / [`CUSTODY_DIRECTORY`] for keys.
/// - Reads only: sharedcontext never writes to the directory.
pub trait Directory {
    /// Every member of `org_id`: people and agents, with teams, sponsor and keys.
    fn members(&self, org_id: &str) -> Result<Vec<DirectoryMember>, DirectoryError>;
    /// The memberships of one user (a person may belong to several orgs). Optional: sharedcontext
    /// does not call it; the default refuses it ([`DirectoryError::Unsupported`]).
    fn memberships(&self, user_id: &str) -> Result<Vec<Membership>, DirectoryError> {
        let _ = user_id;
        Err(DirectoryError::Unsupported("memberships"))
    }
}

/// An in-memory directory: members by org.
#[derive(Clone, Debug, Default)]
pub struct StaticDirectory {
    pub members: Vec<DirectoryMember>,
}

impl StaticDirectory {
    pub fn new(members: Vec<DirectoryMember>) -> StaticDirectory {
        StaticDirectory { members }
    }
    /// Members from a JSON array (the shape of [`DirectoryMember`]).
    pub fn from_json(s: &str) -> Result<StaticDirectory, DirectoryError> {
        serde_json::from_str(s).map(StaticDirectory::new).map_err(|e| DirectoryError::Decode(e.to_string()))
    }
}

impl Directory for StaticDirectory {
    fn members(&self, org_id: &str) -> Result<Vec<DirectoryMember>, DirectoryError> {
        Ok(self.members.iter().filter(|m| m.org_id == org_id).cloned().collect())
    }
    fn memberships(&self, user_id: &str) -> Result<Vec<Membership>, DirectoryError> {
        Ok(self.members.iter().filter(|m| m.user_id == user_id).map(|m| Membership { org_id: m.org_id.clone(), member_id: m.member_id.clone(), role: m.role.clone(), kind: m.kind.clone(), lifecycle: m.lifecycle.clone() }).collect())
    }
}
