//! Periodic reconcile by `external_version`: webhooks are hints and GitHub does not
//! redeliver, so on a timer the adapter walks every projected node, compares what GitHub holds
//! with the render of the current fold, re-renders stale ones, and reports externally-changed
//! state as `external.state_changed` signals. It never writes state.

use crate::github::client::Fetched;
use crate::github::outbound::{Action, ProjectError, ProjectOutcome, Projector};
use crate::github::view::NodeView;
use crate::work::Event;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The render equals GitHub's copy and `external_version` matches the fold's watermark.
    InSync,
    /// GitHub changed since the last sync (version moved) and/or the fold moved: re-rendered.
    Rerendered,
    /// GitHub holds a closed/reopened issue the fold does not: signal emitted, body re-rendered.
    ExternalStateDrift { github_state: String },
    /// No github ref and nothing found by marker: created now.
    Created,
    Skipped(String),
    Failed(String),
}

#[derive(Clone, Debug)]
pub struct NodeReport {
    pub node_id: String,
    pub verdict: Verdict,
    pub known_version: Option<String>,
    pub external_version: Option<String>,
    pub events: Vec<Event>,
    /// The section of an issue the projector did not open was appended again
    /// after its markers were removed.
    pub section_restored: bool,
}

#[derive(Clone, Debug, Default)]
pub struct ReconcileReport {
    pub nodes: Vec<NodeReport>,
}

impl ReconcileReport {
    pub fn events(&self) -> Vec<Event> {
        self.nodes.iter().flat_map(|n| n.events.iter().cloned()).collect()
    }
    pub fn count(&self, pred: impl Fn(&Verdict) -> bool) -> usize {
        self.nodes.iter().filter(|n| pred(&n.verdict)).count()
    }
}

/// Reconcile every view. Issue nodes: conditional GET → compare version + body → re-render.
/// Change nodes: sticky comment compare (through the projector). Terminal nodes without a ref are
/// left alone (nothing to create for history).
pub async fn reconcile(projector: &Projector, views: &[NodeView]) -> ReconcileReport {
    let mut report = ReconcileReport::default();
    for v in views {
        report.nodes.push(reconcile_one(projector, v).await);
    }
    report
}

pub async fn reconcile_one(projector: &Projector, v: &NodeView) -> NodeReport {
    let known_version = v.github_ref().and_then(|r| r.synced.as_ref()).and_then(|s| s.external_version.clone());
    let mut rep = NodeReport { node_id: v.id.clone(), verdict: Verdict::InSync, known_version: known_version.clone(), external_version: None, events: vec![], section_restored: false };

    if v.kind == "change" {
        return match projector.project(v).await {
            Ok(o) => finish(rep, o),
            Err(e) => {
                rep.verdict = Verdict::Failed(e.to_string());
                rep
            }
        };
    }

    if v.github_ref().is_none() && v.is_terminal() {
        rep.verdict = Verdict::Skipped("closed before it was ever projected".into());
        return rep;
    }

    // External state drift check (issue nodes with a ref): GitHub closed ≠ fold open, or vice versa.
    let mut drift: Option<String> = None;
    if let Some(number) = v.github_ref().and_then(|r| crate::github::client::parse_external_id(&r.external_id)).map(|(_, _, n)| n) {
        match projector.client.get_issue(number, None).await {
            Ok(Fetched::Modified(issue)) => {
                let gh_closed = issue.state == "closed";
                // an external close is always a signal; "GitHub open, fold closed" is only one when
                // GitHub moved since our last write (a reopen) — otherwise the fold simply advanced
                let version_moved = known_version.as_deref() != Some(issue.updated_at.as_str());
                let drifted = if gh_closed { !v.is_terminal() } else { v.is_terminal() && version_moved };
                if drifted {
                    drift = Some(issue.state.clone());
                    let (from, to) = if gh_closed { ("open", "closed") } else { ("closed", "open") };
                    let reference = format!("reconcile:{}", issue.updated_at);
                    let src = crate::github::events::provenance("reconcile", Some(&reference), None, None);
                    match projector.author.external_state_changed(&v.id, from, to, "reconcile", issue.state_reason.as_deref(), &reference, Some(&issue.state), Some(&src)) {
                        Ok(e) => rep.events.push(e),
                        Err(e) => {
                            rep.verdict = Verdict::Failed(e.to_string());
                            return rep;
                        }
                    }
                }
            }
            Ok(Fetched::NotModified) => {}
            Err(e) => {
                rep.verdict = Verdict::Failed(e.to_string());
                return rep;
            }
        }
    }

    match projector.project(v).await {
        Ok(o) => {
            let mut rep = finish(rep, o);
            if let Some(s) = drift {
                rep.verdict = Verdict::ExternalStateDrift { github_state: s };
            }
            rep
        }
        Err(e) => {
            rep.verdict = Verdict::Failed(match e {
                ProjectError::GitHub(g) => g.to_string(),
                other => other.to_string(),
            });
            rep
        }
    }
}

fn finish(mut rep: NodeReport, o: ProjectOutcome) -> NodeReport {
    rep.external_version = o.external_version.clone();
    rep.section_restored = o.section_restored;
    rep.verdict = match o.action {
        Action::Created => Verdict::Created,
        Action::Updated | Action::Healed | Action::CommentWritten => Verdict::Rerendered,
        Action::Unchanged => {
            // body identical; the version moved only if someone touched labels/metadata outside our namespace
            if rep.known_version.is_some() && rep.known_version != o.external_version {
                Verdict::Rerendered
            } else {
                Verdict::InSync
            }
        }
        Action::Skipped(s) => Verdict::Skipped(s),
    };
    rep.events.extend(o.events);
    rep
}
