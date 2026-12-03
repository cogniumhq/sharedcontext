//! The window list: what a removed or paused person signed between the directory's change and
//! the log's stop.
//!
//! A person holds their own key, so nothing outside the log refuses their signature until a
//! steward signs the log's copy of the change. Signatures made in that window stay: the log
//! is append-only and re-verifies history against the registry at each seq. The loop **lists
//! them** for the steward to review and, where needed, reverse with the events that already exist
//! (`node.reopened`, steward reversals); no service ever reverses for a person.
//!
//! For each registry `person` or `steward` key the latest pass does not list, unrevoked, for an
//! `active` member (the keys the door refuses, [`crate::directory::door`]), a [`Window`] holds the events
//! signed by that key:
//! - **from** ([`WindowStart`]): after the last pass that saw the key listed, unrevoked, for an
//!   `active` member, as every event received after that pass's read has a higher seq than the
//!   log's head when the pass started. The listing gives no time for the change itself,
//!   so this may hold up to one pass of events received before the change: a superset, never a
//!   gap. With no such pass on record, a revoked key's window starts at its `revokedAt`, and any
//!   other key's at the start of the log;
//! - **to**: the log's stop ([`log_stop`]), once a steward has signed it; until then, the head.
//!
//! Each listed event names the quorum it entered when it is an approval (`gate.approved`), and
//! the window names every quorum its approvals entered: an approval in the window still counts.

use crate::directory::door::{DoorRefusal, MemberView};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use crate::signed::Registry;
use crate::work::org::OrgState;

/// The most events one window lists; [`Window::total`] counts them all.
pub const WINDOW_LIST_MAX: usize = 500;

/// The last pass that saw a key listed, unrevoked, for an `active` member.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ActiveMark {
    /// when the pass read the directory (ms)
    pub at_ms: u64,
    /// the log's head when the pass started, before it read the directory
    pub head: u64,
}

/// Where a window starts.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "from", rename_all = "snake_case")]
pub enum WindowStart {
    /// after the last pass that saw the key active: events with a seq above that pass's head
    Pass { at_ms: u64, head: u64 },
    /// no such pass on record, the key revoked: events received at or after its `revokedAt` (ms)
    RevokedAt { at_ms: u64 },
    /// no such pass on record: every event of the key
    Unknown,
}

impl WindowStart {
    /// The start for `key`: its mark when there is one, else its `revokedAt` in `view`, else
    /// unknown.
    pub fn of(mark: Option<&ActiveMark>, view: &MemberView, key: &str) -> WindowStart {
        if let Some(m) = mark {
            return WindowStart::Pass { at_ms: m.at_ms, head: m.head };
        }
        match view.revoked_at(key).and_then(parse_time_ms) {
            Some(at_ms) => WindowStart::RevokedAt { at_ms },
            None => WindowStart::Unknown,
        }
    }
    /// The seq a scan for this window starts after.
    pub fn scan_after(&self) -> u64 {
        match self {
            WindowStart::Pass { head, .. } => *head,
            _ => 0,
        }
    }
    fn admits(&self, seq: u64, received_at_ms: u64) -> bool {
        match self {
            WindowStart::Pass { head, .. } => seq > *head,
            WindowStart::RevokedAt { at_ms } => received_at_ms >= *at_ms,
            WindowStart::Unknown => true,
        }
    }
}

/// An approval gate an event's approval entered: the node and the gate's `ref`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Quorum {
    pub node: String,
    #[serde(rename = "ref")]
    pub ref_: String,
}

/// One event a stopped key signed in its window.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct WindowEvent {
    pub seq: u64,
    pub id: String,
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    pub received_at_ms: u64,
    /// a `gate.approved`: the quorum it entered
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quorum: Option<Quorum>,
}

impl WindowEvent {
    /// The listing of a stored event (NIP-01 JSON, `content` a JSON string).
    pub fn of(seq: u64, received_at_ms: u64, event: &Value) -> WindowEvent {
        let tag = |name: &str| {
            event.get("tags").and_then(Value::as_array).and_then(|ts| ts.iter().find(|t| t.get(0).and_then(Value::as_str) == Some(name))).and_then(|t| t.get(1)).and_then(Value::as_str).map(String::from)
        };
        let event_type = tag(crate::signed::TYPE_TAG).unwrap_or_default();
        let node = tag("n");
        let quorum = if event_type == "gate.approved" {
            let content = event.get("content").and_then(Value::as_str).and_then(|c| serde_json::from_str::<Value>(c).ok());
            let r = content.as_ref().and_then(|c| c.get("ref")).and_then(Value::as_str).map(String::from);
            match (node.clone(), r) {
                (Some(node), Some(ref_)) => Some(Quorum { node, ref_ }),
                _ => None,
            }
        } else {
            None
        };
        WindowEvent { seq, id: event.get("id").and_then(Value::as_str).unwrap_or_default().to_string(), event_type, node, received_at_ms, quorum }
    }
}

/// One stopped key's window.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Window {
    pub pubkey: String,
    /// the key's registry role: `person` · `steward`
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
    /// why the directory stops the key: `gone` · `revoked` · `paused` · `retired`
    pub why: String,
    pub start: WindowStart,
    /// the log's stop, once a steward signed it ([`log_stop`]); none: the window is still open
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_seq: Option<u64>,
    /// every event the key signed in the window
    pub total: usize,
    /// the first [`WINDOW_LIST_MAX`] of them, in seq order
    pub events: Vec<WindowEvent>,
    /// `total` is more than the events listed
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
    /// every quorum an approval in the window entered (of all `total` events), sorted
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quorums: Vec<Quorum>,
}

impl Window {
    /// An empty window for `key`, stopped in the directory for `why`.
    pub fn new(key: &str, role: &str, why: &DoorRefusal, start: WindowStart, stop_seq: Option<u64>) -> Window {
        Window { pubkey: key.to_string(), role: role.to_string(), member_id: why.member_id().map(String::from), why: why.why().to_string(), start, stop_seq, total: 0, events: vec![], truncated: false, quorums: vec![] }
    }
    /// Is an event of this key, at `seq` and received at `received_at_ms`, in the window?
    pub fn admits(&self, seq: u64, received_at_ms: u64) -> bool {
        self.stop_seq.is_none_or(|s| seq < s) && self.start.admits(seq, received_at_ms)
    }
    /// The last seq a scan of this window reads, with the log's head at `head`.
    pub fn scan_to(&self, head: u64) -> u64 {
        match self.stop_seq {
            Some(s) => s.saturating_sub(1).min(head),
            None => head,
        }
    }
    /// Count and list an event the window admits (in seq order).
    pub fn push(&mut self, e: WindowEvent) {
        self.total += 1;
        if let Some(q) = &e.quorum {
            if let Err(i) = self.quorums.binary_search(q) {
                self.quorums.insert(i, q.clone());
            }
        }
        if self.events.len() < WINDOW_LIST_MAX {
            self.events.push(e);
        } else {
            self.truncated = true;
        }
    }
}

/// The registry's `person` and `steward` keys, split by what `view` says of each: `Ok(key)` when
/// it lists the key, unrevoked, for an `active` member; `Err((key, role, why))` otherwise.
pub fn split(view: &MemberView, registry: &Registry) -> Vec<Result<String, (String, String, DoorRefusal)>> {
    registry
        .actors
        .iter()
        .filter(|(_, a)| matches!(a.role.as_str(), "person" | "steward"))
        .map(|(pk, a)| match view.stop(pk) {
            None => Ok(pk.clone()),
            Some(why) => Err((pk.clone(), a.role.clone(), why)),
        })
        .collect()
}

/// The log's stop for `key`, stopped in the directory for `why`: the seq of the profile version
/// in force, when its lifecycle is `retired`, or `paused` for a key the directory has paused. A
/// later version that keeps that lifecycle moves the seq later, so the window may list events
/// the log took after its stop (a superset). `None`: no steward has signed the stop yet.
pub fn log_stop(org: &OrgState, key: &str, why: &DoorRefusal) -> Option<u64> {
    let p = org.profile(key)?;
    let stopped = match why {
        DoorRefusal::Inactive { lifecycle, .. } if lifecycle == "paused" => matches!(p.lifecycle.as_str(), "paused" | "retired"),
        _ => p.lifecycle == "retired",
    };
    stopped.then_some(p.seq)
}

/// An RFC 3339 time (`2026-11-17T09:02:00Z`, `…+01:00`, fractions dropped) → ms since the
/// epoch, rounded down (a window from it is then a superset).
pub fn parse_time_ms(s: &str) -> Option<u64> {
    let s = s.trim();
    let b = s.as_bytes();
    if b.len() < 19 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't' | b' ') || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r).and_then(|x| x.parse::<i64>().ok());
    let (y, mo, d, h, mi, se) = (n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 60 {
        return None;
    }
    let rest = &s[19..];
    let rest = rest.trim_start_matches(|c: char| c == '.' || c.is_ascii_digit());
    let offset = match rest {
        "Z" | "z" => 0,
        o if o.len() == 6 && matches!(&o[..1], "+" | "-") && &o[3..4] == ":" => {
            let sign = if o.starts_with('-') { -1 } else { 1 };
            sign * (o[1..3].parse::<i64>().ok()? * 3600 + o[4..6].parse::<i64>().ok()? * 60)
        }
        _ => return None,
    };
    // days from civil (H. Hinnant)
    let y2 = if mo <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let doy = (153 * ((mo + 9) % 12) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let secs = days * 86_400 + h * 3600 + mi * 60 + se - offset;
    u64::try_from(secs).ok().map(|s| s * 1000)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn times_parse_to_ms_rounded_down() {
        assert_eq!(parse_time_ms("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(parse_time_ms("2025-10-24T10:00:00Z"), Some(1_761_300_000_000));
        assert_eq!(parse_time_ms("2025-10-24T10:00:00.999Z"), Some(1_761_300_000_000));
        assert_eq!(parse_time_ms("2025-10-24T12:00:00+02:00"), Some(1_761_300_000_000));
        for bad in ["", "yesterday", "2025-10-24", "2025-13-24T10:00:00Z", "2025-10-24T10:00:00+0200"] {
            assert_eq!(parse_time_ms(bad), None, "{bad}");
        }
    }

    #[test]
    fn an_approval_names_its_quorum_and_the_list_is_capped() {
        let ev = |seq: u64, x: &str, content: Value| json!({"id": format!("e{seq}"), "pubkey": "aa", "tags": [[crate::signed::TYPE_TAG, x], ["n", "tk_1"]], "content": content.to_string()});
        let a = WindowEvent::of(7, 70, &ev(7, "gate.approved", json!({"ref": "decision:1"})));
        assert_eq!(a.quorum, Some(Quorum { node: "tk_1".into(), ref_: "decision:1".into() }));
        assert_eq!((a.event_type.as_str(), a.node.as_deref(), a.id.as_str()), ("gate.approved", Some("tk_1"), "e7"));
        assert_eq!(WindowEvent::of(8, 80, &ev(8, "note.added", json!({"text": "x"}))).quorum, None);

        let mut w = Window::new("aa", "steward", &DoorRefusal::Inactive { member_id: "m-1".into(), lifecycle: "paused".into() }, WindowStart::Pass { at_ms: 1, head: 10 }, Some(20));
        assert!(!w.admits(10, 99) && w.admits(11, 0) && w.admits(19, 0) && !w.admits(20, 0), "after the pass's head, before the stop");
        assert_eq!((w.scan_to(100), w.why.as_str(), w.member_id.as_deref()), (19, "paused", Some("m-1")));
        for i in 0..(WINDOW_LIST_MAX as u64 + 2) {
            w.push(WindowEvent::of(i, i, &ev(i, "gate.approved", json!({"ref": if i % 2 == 0 { "a" } else { "b" }}))));
        }
        assert_eq!((w.total, w.events.len(), w.truncated, w.quorums.len()), (WINDOW_LIST_MAX + 2, WINDOW_LIST_MAX, true, 2));

        let revoked = Window::new("aa", "person", &DoorRefusal::Revoked { member_id: "m-1".into() }, WindowStart::RevokedAt { at_ms: 5000 }, None);
        assert!(!revoked.admits(1, 4999) && revoked.admits(1, 5000) && revoked.admits(u64::MAX, 6000), "from revokedAt, open");
        assert_eq!(revoked.start.scan_after(), 0);
        assert!(Window::new("aa", "person", &DoorRefusal::Orphan, WindowStart::Unknown, None).admits(1, 0));
    }
}
