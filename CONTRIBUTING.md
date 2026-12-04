# Contributing to sharedcontext

Thank you for helping. This page says how to propose a change and what a change needs before it
is merged.

## Before you start

- **Bugs and small fixes:** open a pull request directly, or an issue first if you are unsure.
- **New behaviour, a new event type or field, or a change to the contract
  (`tools-node/contracts/sharedcontext-1/`):** open an issue first and describe the problem. A
  change to how a log folds is a policy switch recorded in the log, never a build option, so it
  needs agreement on the design before code.
- **Security issues:** do not open a public issue; see [SECURITY.md](SECURITY.md).

## What a pull request needs

1. **Tests.** New behaviour comes with tests in `crates/sharedcontext/tests/<module>/`. Every test
   file there must be a declared `[[test]]` target in `crates/sharedcontext/Cargo.toml`
   (`node scripts/test-targets-check.mjs` checks this).
2. **The checks pass locally:**
   ```sh
   cargo test --workspace --locked --features sharedcontext/dev-tools
   (cd tools-node && npm ci && npm test)
   (cd js && npm ci && npm run build && npm test)
   ```
   CI runs the same, plus each module's feature alone, the conformance suite, `cargo deny` and a
   secret scan.
3. **The two folds agree.** A change to the fold or to event content changes the TypeScript fold
   in `tools-node/fold-ts/` in the same pull request; the fixture tests compare both byte for byte.
4. **The fixture set.** If your change needs new fixture events, extend the scenario in
   `crates/sharedcontext/src/work/fixture.rs` and regenerate with
   `cargo run -p sharedcontext --features dev-tools --bin gen-fixture`; regenerating is byte-identical, so the diff
   shows exactly what changed. Update the pins in the contract's README and `fixtures.json`.
5. **Docs.** Update the docs a user or operator reads (`docs/runbook.md`, the module docs) when
   behaviour they see changes.
6. **Sign-off.** Every commit is signed off under the Developer Certificate of Origin (below).

Keep pull requests focused: one change, with a description that says what changes for a user and
why.

## Developer Certificate of Origin

By contributing you certify the [Developer Certificate of Origin](https://developercertificate.org/)
version 1.1: that you wrote the change or otherwise have the right to submit it under the
project's licenses. Add a `Signed-off-by` line to each commit, with your real name and an email
you can be reached at:

```
Signed-off-by: Jane Doe <jane@example.com>
```

`git commit -s` adds it for you. Maintainers check the sign-off before merging, and ask for it
when a commit lacks one.

## License of contributions

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in
this project by you, as defined in the Apache-2.0 license, shall be dual licensed under MIT and
Apache-2.0, without any additional terms or conditions.
