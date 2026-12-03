//! The registry drafts of the role mapping: compare each active person member's registry role, from
//! the map in force ([`DirectoryRoles`]), with the registry at head, and draft at most two
//! `project.policy_set` events for a steward:
//!
//! - **narrowing** (`RegistryNarrow`): a steward demoted to `person`, a key whose roles now map to
//!   `none` dropped from the registry;
//! - **widening** (`RegistryWiden`): a `person` promoted to `steward`, a new active person key
//!   added (stage and limits from the section's `defaults`, the label naming the member id).
//!
//! Each draft carries the registry as it would stand with **only its own kind's** differences
//! applied to the base, so the narrowing never waits on a widening; once either is signed the
//! base moves and the next pass drafts again from head (each draft is pinned to its base by its
//! client id). Never drafted: an agent (only enrolment makes one), `system`, `adapter`, a member
//! that is not `active` (its profile drafts carry pause and removal), and a narrowing that would
//! leave no usable steward (withheld and reported as `last_steward`). Widening is always a
//! steward's signature: no service signer is ever asked to sign these drafts.

use crate::directory::model::DirectoryMember;
use crate::directory::reconcile::{Draft, DraftKind};
use serde::{Deserialize, Serialize};
use serde_json::json;
use crate::signed::{Actor, Registry};
use std::collections::BTreeMap;
use crate::work::directory_roles::DirectoryRoles;
use crate::work::org::OrgState;
use crate::work::policy::Policy;
use crate::work::types::PolicyDoc;

/// The pass report's role-mapping part.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RoleReport {
    /// `(member id, custom role)` with no entry in the map
    pub unmapped_role: Vec<(String, String)>,
    /// active person members with no live key: nothing to register
    pub no_key: Vec<String>,
    /// the narrowing was withheld: it would leave no usable steward
    pub last_steward: bool,
    /// keys whose registry role the narrowing changes, `(pubkey, from, to)`; `to` = `none` drops it
    pub narrowed: Vec<(String, String, String)>,
    /// keys whose registry role the widening changes, `(pubkey, from, to)`; `from` = `none` adds it
    pub widened: Vec<(String, String, String)>,
    /// the section `params.directory_roles` in force does not parse: no registry change is drafted
    /// (never a fall back to the defaults); the refusal's detail
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section_invalid: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoleDrafts {
    /// narrowings first
    pub drafts: Vec<Draft>,
    pub report: RoleReport,
}

fn draft(kind: DraftKind, actors: BTreeMap<String, Actor>, why: String) -> Draft {
    let doc = PolicyDoc { actors, params: None };
    Draft { kind, pubkey: String::new(), member_id: None, event_type: "project.policy_set".into(), content: json!({"policy_ref": doc.policy_ref(), "actors": doc.actors}), why }
}

/// The registry drafts for `members` against `registry` (in force at head) under `map`. `org` and
/// `policy` decide which stewards are usable (`crate::work::org::usable_stewards`) at `now`.
pub fn registry_drafts(members: &[DirectoryMember], registry: &Registry, map: &DirectoryRoles, org: &OrgState, policy: &Policy, now: u64) -> RoleDrafts {
    let mut out = RoleDrafts::default();
    let mut narrow = registry.actors.clone();
    let mut widen = registry.actors.clone();
    let (stage, limits) = map.entry_defaults();
    let mut sorted: Vec<&DirectoryMember> = members.iter().filter(|m| !m.is_agent() && m.lifecycle == "active").collect();
    sorted.sort_by(|a, b| a.member_id.cmp(&b.member_id));
    for m in sorted {
        let (want, unmapped) = map.registry_role(&m.role);
        out.report.unmapped_role.extend(unmapped.into_iter().map(|r| (m.member_id.clone(), r)));
        let Some(pk) = m.pubkey() else {
            out.report.no_key.push(m.member_id.clone());
            continue;
        };
        let have = registry.get(pk).map(|a| a.role.as_str());
        match (have, want) {
            // never touch a key the directory does not grant: agents, system, adapters, evaluators
            (Some(r), _) if !matches!(r, "person" | "steward") => {}
            (Some(r), Some(w)) if r == w => {}
            (Some("steward"), Some("person")) => {
                narrow.get_mut(pk).expect("listed").role = "person".into();
                out.report.narrowed.push((pk.into(), "steward".into(), "person".into()));
            }
            (Some(r), None) => {
                narrow.remove(pk);
                out.report.narrowed.push((pk.into(), r.into(), "none".into()));
            }
            (Some(r), Some(w)) => {
                widen.get_mut(pk).expect("listed").role = w.into();
                out.report.widened.push((pk.into(), r.into(), w.into()));
            }
            (None, Some(w)) => {
                let mut a = Actor::new(w, &format!("member:{}", m.member_id));
                a.stage = stage.clone();
                a.limits = limits.clone();
                widen.insert(pk.to_string(), a);
                out.report.widened.push((pk.into(), "none".into(), w.into()));
            }
            (None, None) => {}
        }
    }
    if !out.report.narrowed.is_empty() {
        let before = crate::work::org::usable_stewards(policy, org, registry, now);
        let after = crate::work::org::usable_stewards(policy, org, &Registry { actors: narrow.clone() }, now);
        if !before.is_empty() && after.is_empty() {
            out.report.last_steward = true;
        } else {
            out.drafts.push(draft(DraftKind::RegistryNarrow, narrow, format!("directory: {} registry role(s) narrowed", out.report.narrowed.len())));
        }
    }
    if !out.report.widened.is_empty() {
        out.drafts.push(draft(DraftKind::RegistryWiden, widen, format!("directory: {} registry role(s) widened; a steward's signature", out.report.widened.len())));
    }
    out
}
