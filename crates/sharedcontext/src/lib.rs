//! sharedcontext: a signed, append-only log of work items that people and agents share, with its
//! fold, policy and rules, a fjall store, the MCP tools, the store-backed tenant service, GitHub
//! sync and the directory port. One crate, one module per part:
//!
//! - [`signed`]: the NIP-01 envelope, BIP-340 signatures, canonical content and the actor registry;
//! - [`work`]: the payload types, the pure fold, the validating log, the policy and its rules;
//! - [`store`]: the fjall-backed store, shipping and restore;
//! - [`retention`]: the archive tier;
//! - [`mcp`]: the MCP tools over the store;
//! - [`github`]: GitHub sync (projection and the inbound webhook stream);
//! - [`directory`]: the directory port and the org-model rules;
//! - [`service`]: the tenant server, as a library a binary composes (its plug points: trackers,
//!   the directory client, an in-process part).
//!
//! `signed`, `work` and `directory` are always built; each other module has the feature of its
//! name (`store`, `retention`, `mcp`, `github`, `service`), and the default features build them
//! all. `parquet` adds the archive tier's Parquet segments, `s3` the S3 ship target.

#![cfg_attr(docsrs, feature(doc_cfg))]

pub mod directory;
#[cfg(feature = "github")]
pub mod github;
#[cfg(feature = "mcp")]
pub mod mcp;
#[cfg(feature = "retention")]
pub mod retention;
#[cfg(feature = "service")]
pub mod service;
pub mod signed;
#[cfg(feature = "store")]
pub mod store;
pub mod work;
