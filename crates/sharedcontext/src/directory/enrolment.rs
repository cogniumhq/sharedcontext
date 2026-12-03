//! Enrolment drafts for a directory agent: the `enrol_agent` gate ref a request node carries and
//! the `actor.enrolled` payload its sponsor (or a steward) signs once the approval quorum has
//! cleared that gate.

use crate::directory::model::DirectoryMember;
use serde_json::{json, Value};

/// The ref of the `enrol_agent` gate for `pubkey` (`agent:<pubkey>`).
pub fn gate_ref(pubkey: &str) -> String {
    crate::work::org::enrol_ref(pubkey)
}

/// Why a directory member cannot be enrolled as drafted.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EnrolError {
    #[error("member {0} is not an agent")]
    NotAnAgent(String),
    #[error("agent {0} has no live directory key")]
    NoKey(String),
    #[error("agent {0} has no sponsor in the directory")]
    NoSponsor(String),
    #[error("sponsor {0} has no live directory key")]
    SponsorNoKey(String),
    #[error("sponsor {0} is not an active person")]
    SponsorNotActivePerson(String),
}

/// The `actor.enrolled` payload for `agent`, sponsored by `sponsor` (both directory members):
/// the agent's key, the sponsor's key, the label, and the profile's directory facts (org, teams,
/// member id). `stage` and `limits` are the steward's call, not the directory's.
pub fn actor_enrolled(agent: &DirectoryMember, sponsor: &DirectoryMember, label: &str, stage: &str, limits: Option<crate::signed::Limits>) -> Result<Value, EnrolError> {
    if !agent.is_agent() {
        return Err(EnrolError::NotAnAgent(agent.member_id.clone()));
    }
    let pk = agent.pubkey().ok_or_else(|| EnrolError::NoKey(agent.member_id.clone()))?;
    if agent.sponsor_member_id.as_deref() != Some(sponsor.member_id.as_str()) {
        return Err(EnrolError::NoSponsor(agent.member_id.clone()));
    }
    if sponsor.is_agent() || sponsor.lifecycle != "active" {
        return Err(EnrolError::SponsorNotActivePerson(sponsor.member_id.clone()));
    }
    let spk = sponsor.pubkey().ok_or_else(|| EnrolError::SponsorNoKey(sponsor.member_id.clone()))?;
    let mut v = json!({
        "pubkey": pk,
        "sponsor": spk,
        "label": label,
        "stage": stage,
        "profile": {"org": agent.org_id, "teams": agent.teams, "member_id": agent.member_id},
    });
    if let Some(l) = limits {
        v["limits"] = json!(l);
    }
    Ok(v)
}
