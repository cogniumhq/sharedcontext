//! What the directory says about a member (its `member`, `team_member` and `nostr_key` records),
//! reduced to what the org model reads.

use serde::{Deserialize, Serialize};

/// A member's Nostr key (the directory's `nostr_key`): people self-custody ([`CUSTODY_SELF`],
/// proved by a signed challenge), agents are minted at enrolment and held by the directory
/// ([`CUSTODY_DIRECTORY`]). The same key signs the agent's sharedcontext events. A directory
/// client maps its own wire values onto these two.
///
/// `#[non_exhaustive]`: outside this crate it is built with [`MemberKey::new`] and its public
/// fields set, so a field added later breaks no directory client.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MemberKey {
    /// x-only public key, 64 hex
    pub pubkey: String,
    /// [`CUSTODY_SELF`] · [`CUSTODY_DIRECTORY`]
    #[serde(default)]
    pub custody: String,
    /// set when the key was revoked; a revoked key maps to nothing
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// One member of an org: a person or an agent.
///
/// `#[non_exhaustive]`: outside this crate it is built with [`DirectoryMember::new`] (or
/// `Default`, an `active` member with every other field empty) and its public fields set, so a
/// field added later breaks no directory client.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct DirectoryMember {
    pub member_id: String,
    pub org_id: String,
    #[serde(default)]
    pub user_id: String,
    /// `person` · `agent`
    pub kind: String,
    /// the member's org role (owner · admin · member · a custom role)
    #[serde(default)]
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// `active` · `paused` · `retired`
    #[serde(default = "active")]
    pub lifecycle: String,
    /// agents only: the sponsoring member (required for agents)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_member_id: Option<String>,
    /// team ids
    #[serde(default)]
    pub teams: Vec<String>,
    #[serde(default)]
    pub keys: Vec<MemberKey>,
    /// agents only: the directory's own view of whether the sponsor is active (its
    /// `sponsorActive`). Read for drift only: [`crate::directory::reconcile()`] works the sponsor's
    /// state out from the sponsor's own entry, and a disagreement is reported
    /// ([`crate::directory::reconcile::sponsor_active_disagreements`]), never drafted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sponsor_active: Option<bool>,
}

fn active() -> String {
    "active".into()
}

/// `active`, as a listing that leaves `lifecycle` out reads (every other field empty).
impl Default for DirectoryMember {
    fn default() -> DirectoryMember {
        DirectoryMember {
            member_id: String::new(),
            org_id: String::new(),
            user_id: String::new(),
            kind: String::new(),
            role: String::new(),
            title: None,
            lifecycle: active(),
            sponsor_member_id: None,
            teams: vec![],
            keys: vec![],
            sponsor_active: None,
        }
    }
}

/// `active`, as a response that leaves `lifecycle` out reads (every other field empty).
impl Default for Membership {
    fn default() -> Membership {
        Membership { org_id: String::new(), member_id: String::new(), role: String::new(), kind: String::new(), lifecycle: active() }
    }
}

impl MemberKey {
    /// A live (unrevoked) key with this custody ([`CUSTODY_SELF`] or [`CUSTODY_DIRECTORY`]).
    pub fn new(pubkey: impl Into<String>, custody: impl Into<String>) -> MemberKey {
        MemberKey { pubkey: pubkey.into(), custody: custody.into(), revoked_at: None }
    }
    /// The same key, revoked at `at`.
    pub fn revoked(mut self, at: impl Into<String>) -> MemberKey {
        self.revoked_at = Some(at.into());
        self
    }
}

impl DirectoryMember {
    /// A member with these ids and `kind` (`person` · `agent`), `active`, with no role, teams,
    /// sponsor or keys yet; set the other public fields after.
    pub fn new(member_id: impl Into<String>, org_id: impl Into<String>, kind: impl Into<String>) -> DirectoryMember {
        DirectoryMember { member_id: member_id.into(), org_id: org_id.into(), kind: kind.into(), ..DirectoryMember::default() }
    }
    /// The member's sharedcontext key: its one unrevoked Nostr key (`None` with none, or with several,
    /// which the directory should not allow).
    pub fn pubkey(&self) -> Option<&str> {
        let live: Vec<&MemberKey> = self.keys.iter().filter(|k| k.revoked_at.is_none()).collect();
        match live.as_slice() {
            [k] => Some(k.pubkey.as_str()),
            _ => None,
        }
    }
    pub fn is_agent(&self) -> bool {
        self.kind == "agent"
    }
    /// A hosted agent's key: an agent's one unrevoked key ([`Self::pubkey`]) when the directory
    /// holds it (custody [`CUSTODY_DIRECTORY`]), so the directory signs as the agent on request.
    /// `None` for a person, for an agent with no live key or several, and for a live key the
    /// agent holds itself.
    pub fn custodied_key(&self) -> Option<&str> {
        if !self.is_agent() {
            return None;
        }
        let pk = self.pubkey()?;
        self.keys.iter().any(|k| k.revoked_at.is_none() && k.pubkey == pk && k.custody == CUSTODY_DIRECTORY).then_some(pk)
    }
}

/// The `custody` of a key the directory holds and signs with (an agent's minted key).
pub const CUSTODY_DIRECTORY: &str = "directory";
/// The `custody` of a key its member holds (a person's own key).
pub const CUSTODY_SELF: &str = "self";

/// One membership of a user (`GET /v1/users/:userId/memberships`).
///
/// `#[non_exhaustive]`: outside this crate it is built with [`Membership::new`] (or `Default`, an
/// `active` membership with every other field empty) and its public fields set, so a field added
/// later breaks no directory client.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct Membership {
    pub org_id: String,
    pub member_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default = "active")]
    pub lifecycle: String,
}

impl Membership {
    /// An `active` membership with these ids; set the other public fields after.
    pub fn new(org_id: impl Into<String>, member_id: impl Into<String>) -> Membership {
        Membership { org_id: org_id.into(), member_id: member_id.into(), ..Membership::default() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DirectoryError {
    #[error("directory unreachable: {0}")]
    Transport(String),
    #[error("directory refused the credentials (HTTP {0})")]
    Unauthorized(u16),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("directory error HTTP {0}: {1}")]
    Http(u16, String),
    #[error("undecodable directory response: {0}")]
    Decode(String),
    /// The listing for `org` carried members of another org (one org per read).
    #[error("the directory's listing for org {org} carried {foreign} member(s) of another org")]
    WrongOrg { org: String, foreign: usize },
    /// The implementation does not offer this read (the default of an optional port method).
    #[error("the directory does not offer {0}")]
    Unsupported(&'static str),
}
