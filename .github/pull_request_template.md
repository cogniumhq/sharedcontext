## What changes, and why

<!-- What a user, operator or client sees differently, and the reason. Link the issue. -->

## Checklist

- [ ] Tests for new behaviour, in `crates/sharedcontext/tests/<module>/` (and a `[[test]]` entry)
- [ ] `cargo test --workspace --locked --features sharedcontext/dev-tools`, `(cd tools-node && npm ci && npm test)` and `(cd js && npm ci && npm run build && npm test)` pass
- [ ] A change to the fold or to event content changes the TypeScript fold too
- [ ] A fixture or contract change updates the pins
- [ ] Docs updated where users or operators see a change
- [ ] Every commit is signed off (`git commit -s`, Developer Certificate of Origin)
