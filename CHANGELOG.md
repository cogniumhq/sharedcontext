# Changes

Each release is a tag `v<version>` on this repository; the crate `sharedcontext`, the npm package
`@sharedcontext/sdk` and the reference image carry the same version (`Cargo.toml`,
`js/package.json`, `.github/workflows/release.yml`).

## Unreleased

**An agent may cancel its own change that has no pull request** (`sharedcontext/1.11`), off by
default: `close.change.creator_cancels_without_pr` in the policy, or `creator_cancels_without_pr` in
a steward's `project.policy_set{params}` on a running tenant. The key that created the change closes
it with `cancel.reason` one of `no_pull_request`, `run_failed`, `run_cancelled`, `superseded`, and
free text in `reason`. Once a pull request is on the change, only the system or a steward cancels it.

## 0.4.1 — unreleased

0.4.0 was not published. Its release candidate (`v0.4.0-rc.1`, 72e527a) locked serde 1.0.229, which was yanked; 0.4.1 is that code with serde 1.0.230 and serde_json 1.0.157.

The first release cut from this repository alone.

**Breaking: the test-only API is behind the `test-util` feature.** 0.3.0 gated only the store's
raw keyspaces. Now every item that bypasses a check of the log needs the feature: the verifiers
that skip signatures (`work::AcceptAll`, `work::IdOnly`, `store::store::Verification::IdOnlyForTests`),
the constructors that use them (`Log::for_tests`, `Log::for_tests_over`,
`StoreConfig::for_tests`), the event generators (`store::testkit`, `retention::testkit`) and the
fixture scenario (`work::fixture`). A crate that used them in its own tests adds
`features = ["test-util"]` to its dev-dependency; a service never builds with it.
- The fixture's published throwaway keys and ids moved to `work::keys` (`Keyring`, the seeds,
  the pubkeys, `PROJECT`, `FP_SCHEME`, `T0`), which is always built. Their old paths under
  `work::fixture` are gone from a default build with the module itself: a consumer that imported
  `work::fixture::Keyring` (or `PROJECT`, `SEEDS`, …) changes to `work::keys::…`; only a build
  with `test-util` still sees them re-exported there. `ticket-mcp --seed-demo` and the
  conformance suite sign with them as before.
- `sharedcontext-store-check` opens a store as a service does (signatures verified). The new
  `--placeholder-signatures` opens as the test writers do, and the fallback to the test policy for
  a store without `meta/policy` stays, both in a build with `test-util` only; any other build
  refuses them with exit 2.
- `ticket-mcp --insecure-spike` needs a build with `test-util`; `mcp::StoreOptions::config` now
  returns `Result`, refusing the flag in any other build.
- `dev-tools` brings `test-util`; the examples `store_service` and `retention_bench` require it.

**Docs.** The nightly rustdoc future-incompatibility warning (`recursion_depth_exceeding_limit`
through the accept loop's connection future, #6) is fixed by boxing each request's route future.
A first public design document, `docs/design.md`.

**Since 0.3.0 on main, already merged:** the release pre-check of the image package and
Dependabot (#11); a dispatch-only smoke for the untrusted runner set (#12); clippy clean, with
`clippy -D warnings` in CI (#13); the CI container images pinned by digest (#22); the minors
1.7–1.9 of `sharedcontext/1` recorded (#23, docs only); serde_json 1.0.157 (#24).

## 0.3.0 — 2026-12-04

The core alone, released from the integrations repository one last time (its tree copied here as
`v0.3.0`): the crate `sharedcontext` and `@sharedcontext/sdk` 0.3.0, the reference image. The service's directory reads any directory that
serves `sharedcontext-directory/1` (`directory.kind: "http"`); the project's own wire and disk
names (`sharedcontext/1` minor 1.9); three plug points for a composed binary (tracker, directory,
in-process part).

## 0.2.0 — 2026-12-03

The first public release: one commit, the crate and the npm package.
