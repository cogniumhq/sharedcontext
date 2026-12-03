//! The door's per-write check on the signer key: the stop for people before the log follows. A
//! pure check over the directory loop's latest pass, which the ticket service's `/mcp` door calls
//! on every write whatever bearer carries it (behind `directory.door`, off by default; the wiring
//! is the service's `http` and `auth` modules).
//!
//! When the registry holds the signer as `person` or `steward`, the write is taken only if the
//! latest pass lists that key, unrevoked, for a member whose `lifecycle` is `active`. A key that
//! matches no member (an orphan) is refused the same way. Agents, `system` and adapters are not
//! this check's: the signer that holds an agent's key stops it.
//!
//! The same view says which person and steward keys are stopped in the directory, and since
//! when for a revoked key: the window list ([`crate::directory::window`]) reads it.

use crate::directory::model::DirectoryMember;
use std::collections::BTreeMap;

/// What the latest pass said about one person key it listed.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Listed {
    member_id: String,
    lifecycle: String,
    /// the key's `revokedAt`, as the directory gave it
    revoked_at: Option<String>,
}

impl Listed {
    /// How strongly this entry refuses: revoked, then an inactive member, then none.
    fn refusing(&self) -> u8 {
        if self.revoked_at.is_some() {
            2
        } else if self.lifecycle != "active" {
            1
        } else {
            0
        }
    }
}

/// What the latest pass said about each person key it listed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemberView {
    keys: BTreeMap<String, Listed>,
}

/// Why the door refuses a write (answered `403 signer_not_caller` before the log sees it).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DoorRefusal {
    /// the key matches no member of the latest pass
    Orphan,
    /// the key was revoked in the directory
    Revoked { member_id: String },
    /// the member is `paused` or `retired`
    Inactive { member_id: String, lifecycle: String },
}

impl DoorRefusal {
    /// A short name: `gone` (an orphan), `revoked`, or the member's lifecycle (`paused`,
    /// `retired`).
    pub fn why(&self) -> &str {
        match self {
            DoorRefusal::Orphan => "gone",
            DoorRefusal::Revoked { .. } => "revoked",
            DoorRefusal::Inactive { lifecycle, .. } => lifecycle,
        }
    }
    /// The member the key was listed under (none for an orphan).
    pub fn member_id(&self) -> Option<&str> {
        match self {
            DoorRefusal::Orphan => None,
            DoorRefusal::Revoked { member_id } | DoorRefusal::Inactive { member_id, .. } => Some(member_id),
        }
    }
}

impl MemberView {
    /// The view of one pass's members (people only; every key, revoked ones marked). A key listed
    /// under two members (the directory should not allow it) keeps the entry that refuses: revoked
    /// first, then an inactive member, so the order of the listing never opens the door.
    pub fn from_members(members: &[DirectoryMember]) -> MemberView {
        let mut keys: BTreeMap<String, Listed> = BTreeMap::new();
        for m in members.iter().filter(|m| !m.is_agent()) {
            for k in &m.keys {
                let e = Listed { member_id: m.member_id.clone(), lifecycle: m.lifecycle.clone(), revoked_at: k.revoked_at.clone() };
                match keys.get(&k.pubkey) {
                    Some(old) if old.refusing() >= e.refusing() => {}
                    _ => {
                        keys.insert(k.pubkey.clone(), e);
                    }
                }
            }
        }
        MemberView { keys }
    }

    /// Whatever the key's registry role: is it listed, unrevoked, for an `active` member? `None`
    /// when it is; otherwise why not.
    pub fn stop(&self, key: &str) -> Option<DoorRefusal> {
        match self.keys.get(key) {
            None => Some(DoorRefusal::Orphan),
            Some(l) if l.revoked_at.is_some() => Some(DoorRefusal::Revoked { member_id: l.member_id.clone() }),
            Some(l) if l.lifecycle != "active" => Some(DoorRefusal::Inactive { member_id: l.member_id.clone(), lifecycle: l.lifecycle.clone() }),
            Some(_) => None,
        }
    }

    /// The `revokedAt` the latest pass gave for `key`, when it lists the key revoked.
    pub fn revoked_at(&self, key: &str) -> Option<&str> {
        self.keys.get(key).and_then(|l| l.revoked_at.as_deref())
    }

    /// May a write signed by `signer`, whose registry role is `role`, pass the door?
    pub fn check(&self, role: Option<&str>, signer: &str) -> Result<(), DoorRefusal> {
        if !matches!(role, Some("person") | Some("steward")) {
            return Ok(());
        }
        match self.stop(signer) {
            None => Ok(()),
            Some(r) => Err(r),
        }
    }
}
