//! Keep the log's profiles in step with the directory.
//!
//! [`reconcile`] compares the directory's members with the folded profiles and the registry in
//! force and drafts `project.profile_set` events for a steward to sign:
//!
//! | Directory says | Draft |
//! |---|---|
//! | a registered member's org, teams, member id or lifecycle differ from its profile | `profile` (the directory facts replaced; an agent's role, flags and trust kept) |
//! | an agent's sponsor left, is not active, is not a person, has no key, or is another member than the registry owner | `pause` (lifecycle `paused`, sponsor unchanged): "a sponsor change or departure pauses the agent" |
//! | an agent's sponsor changed to a valid person | also `new_sponsor` (sponsor = the new key, lifecycle active): the steward's decision, never signed automatically |
//! | a profiled key is gone from the directory | `retire` (lifecycle `retired`) |
//!
//! Members without a live key, keys not in the registry (a person the steward has not registered,
//! an agent not enrolled) and agents whose registry owner is no longer a registered human (the
//! sponsor cap already refuses them everything; a profile naming that owner would be refused) are
//! reported, not drafted. Nothing is written to the directory.

use crate::directory::model::DirectoryMember;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use crate::signed::Registry;
use std::collections::{BTreeMap, BTreeSet};
use crate::work::org::{OrgState, Profile};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum DraftKind {
    Profile,
    Pause,
    NewSponsor,
    Retire,
    /// a `project.policy_set` narrowing the registry (`crate::directory::roles`)
    RegistryNarrow,
    /// a `project.policy_set` widening the registry; always a steward's signature
    RegistryWiden,
}

/// An unsigned event for a steward: `{type, content}` plus why.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Draft {
    pub kind: DraftKind,
    pub pubkey: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// `project.profile_set`
    pub event_type: String,
    pub content: Value,
    pub why: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Reconciled {
    pub drafts: Vec<Draft>,
    /// member ids with no live key (nothing to map them to)
    pub unmapped: Vec<String>,
    /// `(member id, pubkey)` of members whose key is not in the registry (register or enrol first)
    pub unregistered: Vec<(String, String)>,
    /// `(member id, why)` of members the log cannot take as drafted
    pub skipped: Vec<(String, String)>,
    /// reconcile's gap (ii), with [`ReconcileOptions::close_gaps`]: registry `person` and `steward`
    /// keys that match no directory member, sorted. Reported, never drafted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub orphans: Vec<String>,
}

/// What [`reconcile_with`] does beyond [`reconcile`] (all off by default: the same drafts as
/// [`reconcile`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconcileOptions {
    /// Close reconcile's three gaps. (i) a registered `person` or
    /// `steward` key with no profile whose member is gone gets a `retire`; (ii) registry person
    /// and steward keys that match no member are reported as orphans; (iii) a key the directory
    /// revoked while its member stays gets a `retire` for that key only. Person and steward
    /// drafts come first in the result.
    pub close_gaps: bool,
}

fn human(registry: &Registry, pk: &str) -> bool {
    registry.get(pk).map(|a| matches!(a.role.as_str(), "person" | "steward")).unwrap_or(false)
}

/// The content of a `project.profile_set` (null fields left out).
#[allow(clippy::too_many_arguments)]
fn content(pubkey: &str, kind: &str, sponsor: Option<&str>, org: Option<&str>, teams: &[String], member_id: Option<&str>, keep: Option<&Profile>, lifecycle: &str, why: &str) -> Value {
    let mut m = Map::new();
    m.insert("pubkey".into(), json!(pubkey));
    m.insert("kind".into(), json!(kind));
    m.insert("lifecycle".into(), json!(lifecycle));
    m.insert("teams".into(), json!(teams));
    m.insert("reason".into(), json!(why));
    if let Some(o) = org {
        m.insert("org".into(), json!(o));
    }
    if let Some(x) = member_id {
        m.insert("member_id".into(), json!(x));
    }
    if kind == "agent" {
        if let Some(s) = sponsor {
            m.insert("sponsor".into(), json!(s));
        }
        // the sharedcontext profile proper stays the log's: role, flags, trust
        if let Some(p) = keep {
            if let Some(r) = &p.role {
                m.insert("role".into(), json!(r));
            }
            if let Some(f) = p.flags {
                m.insert("flags".into(), json!(f));
            }
            if let Some(t) = &p.trust {
                m.insert("trust".into(), json!(t));
            }
        }
    } else if let Some(r) = keep.and_then(|p| p.role.clone()) {
        m.insert("role".into(), json!(r));
    }
    Value::Object(m)
}

fn same(p: &Profile, org: Option<&str>, teams: &[String], member_id: Option<&str>, lifecycle: &str, sponsor: Option<&str>) -> bool {
    p.org.as_deref() == org && p.teams == teams && p.member_id.as_deref() == member_id && p.lifecycle == lifecycle && (!p.is_agent() || p.sponsor.as_deref() == sponsor)
}

/// Compare the directory with the log (its folded org state and the registry in force) and draft
/// the steward events that bring the profiles in step. Deterministic: drafts in member-id order,
/// then retirements in pubkey order.
pub fn reconcile(members: &[DirectoryMember], org: &OrgState, registry: &Registry) -> Reconciled {
    reconcile_with(members, org, registry, ReconcileOptions::default())
}

/// [`reconcile`] with options.
pub fn reconcile_with(members: &[DirectoryMember], org: &OrgState, registry: &Registry, opts: ReconcileOptions) -> Reconciled {
    let mut out = reconcile_base(members, org, registry);
    if !opts.close_gaps {
        return out;
    }
    let listed: BTreeSet<&str> = members.iter().flat_map(|m| m.keys.iter().map(|k| k.pubkey.as_str())).collect();
    let live: BTreeSet<&str> = members.iter().filter_map(|m| m.pubkey()).collect();
    let retiring: BTreeSet<String> = out.drafts.iter().filter(|d| d.kind == DraftKind::Retire).map(|d| d.pubkey.clone()).collect();
    for (pk, a) in &registry.actors {
        if !human(registry, pk) || retiring.contains(pk) || org.profile(pk).is_some_and(|p| p.lifecycle == "retired") {
            continue;
        }
        // (iii) a key the directory lists as revoked, its member still listed with another key or none
        let revoked_of = members.iter().find(|m| m.keys.iter().any(|k| k.pubkey == *pk && k.revoked_at.is_some()));
        if let (Some(m), false) = (revoked_of, live.contains(pk.as_str())) {
            let why = format!("directory: member {}'s key is revoked", m.member_id);
            let teams = { let mut t = m.teams.clone(); t.sort(); t.dedup(); t };
            out.drafts.push(Draft { kind: DraftKind::Retire, pubkey: pk.clone(), member_id: Some(m.member_id.clone()), event_type: "project.profile_set".into(), content: content(pk, "person", None, Some(m.org_id.as_str()).filter(|o| !o.is_empty()), &teams, Some(&m.member_id), org.profile(pk), "retired", &why), why });
            continue;
        }
        if listed.contains(pk.as_str()) {
            continue;
        }
        // (i) registered, never profiled, gone from the directory
        if org.profile(pk).is_none() {
            let why = format!("directory: registered {} key {}… is gone from the directory", a.role, pk.chars().take(12).collect::<String>());
            out.drafts.push(Draft { kind: DraftKind::Retire, pubkey: pk.clone(), member_id: None, event_type: "project.profile_set".into(), content: content(pk, "person", None, None, &[], None, None, "retired", &why), why });
        }
        // (ii) whatever its profile says, it matches no member now
        out.orphans.push(pk.clone());
    }
    out.orphans.sort();
    // person and steward drafts first, then agents', each in the order drafted
    out.drafts.sort_by_key(|d| !human(registry, &d.pubkey));
    out
}

fn reconcile_base(members: &[DirectoryMember], org: &OrgState, registry: &Registry) -> Reconciled {
    let mut out = Reconciled::default();
    let by_id: BTreeMap<&str, &DirectoryMember> = members.iter().map(|m| (m.member_id.as_str(), m)).collect();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut sorted: Vec<&DirectoryMember> = members.iter().collect();
    sorted.sort_by(|a, b| a.member_id.cmp(&b.member_id));
    for m in sorted {
        let Some(pk) = m.pubkey() else {
            out.unmapped.push(m.member_id.clone());
            continue;
        };
        seen.insert(pk.to_string());
        let Some(actor) = registry.get(pk) else {
            out.unregistered.push((m.member_id.clone(), pk.to_string()));
            continue;
        };
        let want_kind = if m.is_agent() { "agent" } else { "person" };
        let reg_kind = if actor.role == "agent" { "agent" } else if matches!(actor.role.as_str(), "person" | "steward") { "person" } else { "other" };
        if want_kind != reg_kind {
            out.skipped.push((m.member_id.clone(), format!("directory kind {want_kind}, registry role {}", actor.role)));
            continue;
        }
        let mut teams = m.teams.clone();
        teams.sort();
        teams.dedup();
        let current = org.profile(pk);
        let org_id = Some(m.org_id.as_str()).filter(|o| !o.is_empty());
        let mid = Some(m.member_id.as_str());
        if want_kind == "person" {
            if current.map(|p| same(p, org_id, &teams, mid, &m.lifecycle, None)).unwrap_or(false) {
                continue;
            }
            let why = format!("directory: member {} ({})", m.member_id, m.lifecycle);
            out.drafts.push(Draft { kind: DraftKind::Profile, pubkey: pk.to_string(), member_id: Some(m.member_id.clone()), event_type: "project.profile_set".into(), content: content(pk, "person", None, org_id, &teams, mid, current, &m.lifecycle, &why), why });
            continue;
        }
        // an agent: is its sponsor still a valid one, and still the registry owner?
        let owner = actor.owner.as_deref();
        let Some(owner) = owner.filter(|o| human(registry, o)) else {
            out.skipped.push((m.member_id.clone(), "the registry owner is not a registered human: the sponsor cap refuses this agent everything; a steward sets a new sponsor".into()));
            continue;
        };
        let sponsor = m.sponsor_member_id.as_deref().and_then(|s| by_id.get(s).copied());
        let sponsor_pk = sponsor.and_then(|s| s.pubkey());
        let problem = match sponsor {
            None => Some("sponsor_departed"),
            Some(s) if s.is_agent() => Some("sponsor_not_human"),
            Some(s) if s.lifecycle != "active" => Some("sponsor_inactive"),
            Some(_) if sponsor_pk.is_none() => Some("sponsor_without_key"),
            Some(_) if sponsor_pk != Some(owner) => Some("sponsor_changed"),
            _ => None,
        };
        let lifecycle = match (problem, m.lifecycle.as_str()) {
            (_, "retired") => "retired",
            (Some(_), _) => "paused",
            (None, l) => l,
        };
        if !current.map(|p| same(p, org_id, &teams, mid, lifecycle, Some(owner))).unwrap_or(false) {
            let (kind, why) = match problem {
                Some(p) if lifecycle == "paused" => (DraftKind::Pause, format!("directory: {p} for agent member {}; paused until a steward sets a new sponsor", m.member_id)),
                _ => (DraftKind::Profile, format!("directory: agent member {} ({})", m.member_id, m.lifecycle)),
            };
            out.drafts.push(Draft { kind, pubkey: pk.to_string(), member_id: Some(m.member_id.clone()), event_type: "project.profile_set".into(), content: content(pk, "agent", Some(owner), org_id, &teams, mid, current, lifecycle, &why), why });
        }
        // a changed sponsor that is a valid, registered person: the steward's decision
        if let (Some("sponsor_changed"), Some(new)) = (problem, sponsor_pk) {
            if human(registry, new) && m.lifecycle != "retired" {
                let why = format!("directory: member {}'s sponsor is now member {}", m.member_id, m.sponsor_member_id.clone().unwrap_or_default());
                out.drafts.push(Draft { kind: DraftKind::NewSponsor, pubkey: pk.to_string(), member_id: Some(m.member_id.clone()), event_type: "project.profile_set".into(), content: content(pk, "agent", Some(new), org_id, &teams, mid, current, &m.lifecycle, &why), why });
            } else {
                out.skipped.push((m.member_id.clone(), "the new sponsor is not a registered person yet".into()));
            }
        }
    }
    // profiled keys the directory no longer lists: retire them
    for (pk, p) in &org.profiles {
        if seen.contains(pk) || p.lifecycle == "retired" || registry.get(pk).is_none() {
            continue;
        }
        let sponsor = if p.is_agent() { registry.get(pk).and_then(|a| a.owner.clone()).filter(|o| human(registry, o)) } else { None };
        if p.is_agent() && sponsor.is_none() {
            out.skipped.push((p.member_id.clone().unwrap_or_else(|| pk.clone()), "gone from the directory; the registry owner is not a registered human".into()));
            continue;
        }
        let why = format!("directory: member {} is gone", p.member_id.clone().unwrap_or_else(|| pk.clone()));
        out.drafts.push(Draft { kind: DraftKind::Retire, pubkey: pk.clone(), member_id: p.member_id.clone(), event_type: "project.profile_set".into(), content: content(pk, &p.kind, sponsor.as_deref(), p.org.as_deref(), &p.teams, p.member_id.as_deref(), Some(p), "retired", &why), why });
    }
    out
}

/// The agents whose directory `sponsorActive` disagrees with the value worked out from the
/// listing itself (the sponsor is listed, is a person and is `active`), by member id. Drift only:
/// [`reconcile`] drafts from the sponsor's own entry, never from this flag. Agents without the
/// flag are not compared.
pub fn sponsor_active_disagreements(members: &[DirectoryMember]) -> Vec<String> {
    let by_id: BTreeMap<&str, &DirectoryMember> = members.iter().map(|m| (m.member_id.as_str(), m)).collect();
    let mut out: Vec<String> = members
        .iter()
        .filter(|m| m.is_agent())
        .filter_map(|m| {
            let said = m.sponsor_active?;
            let worked_out = m.sponsor_member_id.as_deref().and_then(|s| by_id.get(s)).map(|s| !s.is_agent() && s.lifecycle == "active").unwrap_or(false);
            (said != worked_out).then(|| m.member_id.clone())
        })
        .collect();
    out.sort();
    out
}
