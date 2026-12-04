//! The GitHub projection of the sharedcontext ticket log.
//!
//! **v1 = mode A** ([`docs/github-adapter.md`](https://github.com/cogniumhq/sharedcontext/blob/main/docs/github-adapter.md)): the native log is truth; every issue-like node
//! becomes a GitHub issue with a rendered body and `sc:` state labels, every change node a sticky
//! comment on its PR, and GitHub's only way back in is the webhook stream relayed as signed events.
//!
//! Adapter rules this crate implements:
//! - **marker-first create** — `outbound.rs` searches `<!-- sharedcontext:node=tk_… -->` before `POST`
//!   and remembers what it created; never two issues for one `node_id`.
//! - **fetch-after-notify** — `inbound.rs` turns a verified delivery into events plus a `ReReadJob`;
//!   the re-read's `updated_at` is the `external_version` watermark in `adapter.synced`.
//! - **periodic reconcile by `external_version`** — `reconcile.rs`.
//! - **debounced whole-body render per node** — `debounce.rs` + `render.rs`; no delta writes.
//! - **external close is a signal** — `external.state_changed`, never a state write.
//! - **never written**: state truth, claims, `covers[]`, evidence, `working` notes.
//! - state carrier: a single-select org issue field where available (not in v1 REST: Projects v2
//!   fields are GraphQL-only, see docs), labels `sc:state:<state>` as the always-present fallback.
//!
//! The adapter **constructs and signs events through a caller-provided signer and returns them**;
//! it never appends. The service validates and appends — the adapter's key has role
//! `adapter` and may sign only `ref.set`, `adapter.synced`, `change.*_event` and
//! `external.state_changed` (plus `node.updated{labels}` once inbound label relay is wanted).

pub mod app_auth;
pub mod client;
pub mod debounce;
pub mod events;
pub mod inbound;
pub mod limits;
pub mod outbound;
pub mod port;
pub mod reconcile;
pub mod render;
pub mod repos;
pub mod view;

pub use client::{ClientConfig, GitHubClient};
pub use debounce::Debouncer;
pub use events::{placeholder_signer, EventAuthor, Signer};
pub use inbound::{Delivery, ReReadJob, SnapshotResolver, WebhookHandler};
pub use outbound::{Projector, SnapshotIndex};
pub use port::{Capabilities, Projection};
pub use repos::{project_repos, repo_key, resolve_node_repo, Instances, Unrouted};
pub use render::{render, render_change, render_issue, IssueBody, RenderConfig};
pub use view::NodeView;
