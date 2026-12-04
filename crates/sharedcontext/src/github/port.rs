//! The projection side of the `SharedContext` port ([`docs/github-adapter.md`](https://github.com/cogniumhq/sharedcontext/blob/main/docs/github-adapter.md)).
//!
//! `src/store/port.rs` defines the storage port (`SharedContext`: append · read · events ·
//! capabilities) and its `Capabilities` record. A one-way projection is not a backend — it has
//! nothing to `append` to and nothing to `read` from — so this crate does not implement that
//! trait. It declares the slice an adapter needs as `Projection`, and shapes `Capabilities`
//! field-for-field like the store's so the two can be unified by a re-export once the port
//! settles.

use crate::github::render::IssueBody;
use crate::github::view::NodeView;
use serde::{Deserialize, Serialize};

/// Mirrors `crate::store::port::Capabilities` (same field names and types).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    /// `github`
    pub backend: String,
    /// Deepest hierarchy mirrored structurally (GitHub sub-issues: 8 levels).
    pub max_depth: u32,
    /// Event types this adapter produces *into* the log from the outside world.
    pub inbound: Vec<String>,
    /// Fields owned on the external side in mode A.
    pub fields_owned: Vec<String>,
    /// `marker` — hidden `<!-- sharedcontext:node=… -->` searched before every create.
    pub idempotency: String,
    /// Gate kinds mirrored natively; GitHub has none.
    pub gate_kinds: Vec<String>,
    /// Goal support: `native` · `mirror` · `none`. GitHub has no goal object: `mirror`.
    #[serde(default = "default_goals")]
    pub goals: String,
    /// How goals are mirrored: `label:sc:goal:<slug>` on every issue that serves a goal (directly
    /// or through its parent tree); goal nodes themselves are not projected.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub goals_as: String,
}

fn default_goals() -> String {
    "none".into()
}

/// What every mode-A projection must do without a network: declare itself and render.
pub trait Projection {
    fn capabilities(&self) -> Capabilities;
    /// Pure whole-body render of one node view.
    fn render(&self, view: &NodeView) -> IssueBody;
}
