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
//! `signed`, `work` and `directory` are always built; every other part has a feature.
//!
//! ## Features
//!
//! | Feature | Enables | Default |
//! |---|---|---|
//! | `store` | [`store`]: the fjall store, shipping and restore, and the binary `sharedcontext-store-check` | yes, through `service` |
//! | `retention` | [`retention`]: the archive tier | yes, through `parquet` |
//! | `parquet` | the archive tier's Parquet segments | yes |
//! | `mcp` | [`mcp`]: the MCP tools and the stdio server `ticket-mcp` | yes, through `service` |
//! | `github` | [`github`]: the GitHub projection and webhook intake | yes, through `service` |
//! | `directory-http` | `directory::http`, the generic client of the open contract `sharedcontext-directory/1` | yes, through `service` |
//! | `service` | [`service`] and the binaries `sharedcontext-service` and `sharedcontext-steward` | yes |
//! | `s3` | the S3-compatible ship target (the service's `s3` target also needs `service`) | no |
//! | `conformance` | `service::conformance`, the suite a composed binary runs in CI | no |
//! | `dev-signer` | a test-only steward key file signer for the directory loop | no |
//! | `dev-tools` | the development and benchmark binaries and the store's harnesses (brings `test-util`) | no |
//! | `test-util` | the test-only API: the store's raw keyspaces, the verifiers that skip signatures (`AcceptAll`, `IdOnly`, `for_tests`), the event generators (`testkit`) and the fixture scenario (`work::fixture`); each bypasses a check of the log | no |
//!
//! For signing, verifying and folding events only, depend on the crate with
//! `default-features = false`.
//!
//! ## Example: sign and verify an event (no features needed)
//!
//! ```
//! use sharedcontext::signed::{wall_clock, Signer, StaticVerifier, Verifier};
//!
//! let alice = Signer::from_seed("alice");
//! let now = wall_clock();
//! let event = alice
//!     .builder(now, "node.created", "demo", "c-1")
//!     .node("n-1")
//!     .content(serde_json::json!({"kind": "issue", "title": "first"}))
//!     .sign(alice.secret());
//! let raw = serde_json::to_string(&event).unwrap();
//! assert!(StaticVerifier.verify(&raw, now).is_ok());
//! ```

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
