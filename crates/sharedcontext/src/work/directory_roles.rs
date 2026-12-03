//! The mapping from a directory role to a registry role: the policy section
//! `params.directory_roles` of a steward-signed `project.policy_set`, and its defaults.
//!
//! | Directory role | Registry role (default) |
//! |---|---|
//! | `owner` | `steward` (a section may set `person`, never `none`) |
//! | `admin`, `member` | `person` |
//! | a custom role in `map` | its entry: `steward`, `person` or `none` |
//! | a custom role not in `map` | `unmapped`: `person` (default) or `none`, never `steward` |
//! | several roles (`member,auditor`) | the highest: `steward` > `person` > `none` |
//!
//! Agents are never mapped (only enrolment makes an `agent`), and `system` and `adapter` never
//! come from the directory. The log checks the section's shape at a `project.policy_set` when the
//! policy's `org.directory_rules` is on (`invalid_value`); the directory loop reads the section
//! in force at head. The fold ignores it.

use crate::work::fold::ProjectInfo;
use crate::work::log::{rej, Rejected};
use crate::work::verify::RejectReason;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use crate::signed::{Limits, STAGES};
use std::collections::BTreeMap;

pub const SECTION: &str = "directory_roles";
pub const TARGETS: &[&str] = &["steward", "person", "none"];

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EntryDefaults {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stage: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<StrictLimits>,
}

/// `Limits`, read strictly (the section is an authority).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StrictLimits {
    pub events_per_min: u32,
    pub open_claims: u32,
}

/// The section `params.directory_roles`.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DirectoryRoles {
    #[serde(default)]
    pub map: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmapped: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub defaults: Option<EntryDefaults>,
}

fn bad(field: &str, hint: &str) -> Rejected {
    rej(RejectReason::InvalidValue, json!({"params": SECTION, "field": field, "hint": hint}))
}

impl DirectoryRoles {
    /// Parse and check a section (`invalid_value` with the field it fails on).
    pub fn parse(v: &Value) -> Result<DirectoryRoles, Rejected> {
        let s: DirectoryRoles = serde_json::from_value(v.clone()).map_err(|e| rej(RejectReason::InvalidValue, json!({"params": SECTION, "error": e.to_string()})))?;
        for (role, target) in &s.map {
            if !TARGETS.contains(&target.as_str()) {
                return Err(bad(&format!("map.{role}"), "steward, person or none"));
            }
            if role == "owner" && target == "none" {
                return Err(bad("map.owner", "an org's owners are always in its log: steward or person"));
            }
        }
        if let Some(u) = &s.unmapped {
            if u != "person" && u != "none" {
                return Err(bad("unmapped", "person or none (steward only by an explicit entry)"));
            }
        }
        if let Some(st) = s.defaults.as_ref().and_then(|d| d.stage.as_ref()) {
            if !STAGES.contains(&st.as_str()) {
                return Err(bad("defaults.stage", "shadow, nonprod or prod"));
            }
        }
        Ok(s)
    }

    /// The section of a `project.policy_set`'s `params`, if it carries one.
    pub fn from_params(params: Option<&Value>) -> Result<Option<DirectoryRoles>, Rejected> {
        match params.and_then(|p| p.get(SECTION)) {
            Some(v) => DirectoryRoles::parse(v).map(Some),
            None => Ok(None),
        }
    }

    /// The section in force at `seq`: the last `project.policy_set` effective by then whose
    /// `params` carry one (a new section replaces the last one whole); the defaults without one.
    /// A section that does not parse (one signed while `org.directory_rules` was off, and so never
    /// checked) is an error, never a silent fall back to the defaults: the loop then drafts no
    /// registry change and reports it.
    pub fn in_force(project: &ProjectInfo, seq: u64) -> Result<DirectoryRoles, Rejected> {
        match project.policy_history.iter().filter(|r| r.effective_seq <= seq).rev().find_map(|r| r.params.as_ref().and_then(|p| p.get(SECTION))) {
            Some(v) => DirectoryRoles::parse(v),
            None => Ok(DirectoryRoles::default()),
        }
    }

    fn rank(t: &str) -> u8 {
        match t {
            "steward" => 2,
            "person" => 1,
            _ => 0,
        }
    }

    /// One directory role's target, and whether it was a custom role without an entry.
    pub fn target_of(&self, role: &str) -> (&str, bool) {
        if let Some(t) = self.map.get(role) {
            return (t.as_str(), false);
        }
        match role {
            "owner" => ("steward", false),
            "admin" | "member" => ("person", false),
            _ => (self.unmapped.as_deref().unwrap_or("person"), true),
        }
    }

    /// A member's registry role from its comma-separated `roles` (the highest), and the custom
    /// roles it holds that have no entry (`unmapped_role` in the pass report). `none` maps to no
    /// entry.
    pub fn registry_role(&self, roles: &str) -> (Option<&'static str>, Vec<String>) {
        let mut best = 0u8;
        let mut unmapped = vec![];
        let mut any = false;
        for r in roles.split(',').map(str::trim).filter(|r| !r.is_empty()) {
            any = true;
            let (t, custom) = self.target_of(r);
            if custom {
                unmapped.push(r.to_string());
            }
            best = best.max(Self::rank(t));
        }
        if !any {
            // a member with no role reads as `member`
            best = Self::rank(self.target_of("member").0);
        }
        let role = match best {
            2 => Some("steward"),
            1 => Some("person"),
            _ => None,
        };
        (role, unmapped)
    }

    /// The stage and limits of an entry the loop drafts for a key that has none.
    pub fn entry_defaults(&self) -> (String, Limits) {
        let d = self.defaults.clone().unwrap_or_default();
        let base = crate::signed::Actor::new("person", "");
        (d.stage.unwrap_or(base.stage), d.limits.map(|l| Limits { events_per_min: l.events_per_min, open_claims: l.open_claims }).unwrap_or(base.limits))
    }
}
