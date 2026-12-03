# GitHub adapter (`sharedcontext::github`) — v1, mode A

One-way projection of the sharedcontext log to GitHub Issues plus the one inbound stream (PR / issue webhooks). Implements these adapter rules: marker-first create, fetch-after-notify, periodic reconcile by `external_version`, debounced whole-body render, external close is a signal, native-only set never written. All tests run against wiremock with recorded request/response JSON in `crates/sharedcontext/tests/github/fixtures/`; nothing calls github.com.

```
src/github/view.rs       NodeView: the slice of ProjectState::node_view the projection reads (unknown fields ignored)
src/github/render.rs     render_issue / render_change → IssueBody{title, body_markdown, labels}; marker; sc: labels
src/github/app_auth.rs   AppInstallation: app JWT → installation token, kept 50 min (or to expires_at − 5 min), re-minted on age or 401
src/github/client.rs     reqwest client: search · issues · pulls · comments · sub_issues · dependencies; ETag reads
src/github/limits.rs     token bucket for content-creating calls + Retry-After / x-ratelimit-reset backoff
src/github/debounce.rs   per-node coalescing (default 2 s, bounded by max_delay), latest view wins
src/github/outbound.rs   Projector: marker-first create · heal · whole-body update · relations · events
src/github/events.rs     EventAuthor: ref.set · adapter.synced · change.external_event · external.state_changed (signer closure)
src/github/inbound.rs    WebhookHandler (HMAC verify → events + ReReadJob) · reread() (fetch-after-notify)
src/github/reconcile.rs  reconcile(views): version + body compare, re-render stale, signal external drift
src/github/port.rs       Projection trait + Capabilities (shaped like the store's port, `store::port`)
tests/github/     golden_render · outbound · inbound · reconcile · app_auth · multi_repo · body_sections; fixtures/{webhooks,rest}; snapshots/
```

## 1. GitHub App setup for a live run

Create a **GitHub App** (org-owned), install it on the repositories that host projections.

| Setting | Value | Why |
|---|---|---|
| Permissions → Repository → **Issues** | Read & write | create/update issues, labels on issues, sub-issues, dependencies |
| Permissions → Repository → **Pull requests** | **Read & write** | the change projection's sticky comment on the PR (`POST …/issues/{pr}/comments`, `PATCH …/issues/comments/{id}`), and `GET /pulls/{n}` on re-read. GitHub's issue-comment endpoints serve issues and pull requests alike, and on a pull request's number they are checked against the **Pull requests** permission, not Issues (GitHub's REST reference lists them under both, "at least one of" Issues or Pull requests; its *Permissions required for GitHub Apps* says which one applies, in the section notes of its earlier editions: "Endpoints that allow operations on both issues and pull requests will be restricted to issues" under Issues, "… restricted to pull requests" under Pull requests). With Pull requests: Read the comment `POST` answers `403 Resource not accessible by integration`, and every change node fails and parks. The adapter never writes the PR itself (body, labels, state, §2) |
| Permissions → Repository → **Metadata** | Read | mandatory for any app |
| Permissions → Organization → **Custom properties / issue fields** | — (not used in v1) | a single-select org issue field for state would need org-level permission and is GraphQL/preview-gated; labels are the v1 carrier (§4) |
| Subscribe to events | `issues`, `pull_request`, `pull_request_review` (optionally `ping`) | the inbound stream |
| Webhook URL | the service's `/webhooks/github` (with `adapters.github_webhook.enabled`) | handler returns 2XX immediately and schedules the re-read |
| Webhook secret | random ≥ 32 bytes | `X-Hub-Signature-256` HMAC; a delivery without a valid signature is rejected before parsing |
| Token | installation access token, 1 h | two ways, one per `adapters.github[]` entry. **Static** (default): `token_file` / `token_env`, sent as is; it lapses after the hour, so it suits tests and short runs only. **App** (`adapters.github[].app`: `app_id`, `installation_id`, `private_key_file` or `private_key_env`): `src/github/app_auth.rs` `AppInstallation` mints the token with the app's JWT (RS256, `iss` = app id, `iat` −60 s, `exp` +9 min) via `POST /app/installations/{id}/access_tokens`, keeps it 50 min (or until 5 min before the answer's `expires_at`, if sooner), and re-mints on the next request after that or once after a 401 (`GitHubClient::with_app`). The service reads the key (the PKCS#1 PEM GitHub issues, 0600) and hands it to `AppInstallation`; the projector, the renderer and the events never see it, and it is never logged |

The adapter's **Nostr key** is registered in the project's actor registry with role `adapter`; policy `who` must allow it to sign `ref.set`, `adapter.synced`, `change.external_event`, `external.state_changed`.

Request headers sent: `Accept: application/vnd.github+json`, `X-GitHub-Api-Version: 2022-11-28`, a UA naming the adapter. The sub-issues and issue-dependencies endpoints are GA and served under that version; GitHub's docs currently show `2026-03-10` in examples.

### Endpoints used

| Purpose | Call | Note |
|---|---|---|
| marker search | `GET /search/issues?q=repo:{o}/{r} in:body "tk_…"` | 30 req/min; the body of each candidate is checked for the exact `<!-- sharedcontext:node=tk_… -->`. The search index is eventually consistent — see §5 |
| read | `GET /repos/{o}/{r}/issues/{n}` with `If-None-Match` | 304 costs nothing against the primary limit |
| create / update | `POST /repos/{o}/{r}/issues` · `PATCH …/issues/{n}` | always the whole body; `{title, body, labels}` only, never `state` |
| PR re-read | `GET /repos/{o}/{r}/pulls/{n}` | `updated_at` = `external_version` |
| change comment | `GET/POST …/issues/{n}/comments` · `PATCH …/issues/comments/{id}` | sticky comment carrying the marker |
| parent | `POST /repos/{o}/{r}/issues/{parent}/sub_issues {sub_issue_id}` | `sub_issue_id` is the child's **database `id`**, not its number; `replace_parent` is never sent (parent is native truth; a conflict is reported in `RelationReport`) |
| blocked by | `POST /repos/{o}/{r}/issues/{n}/dependencies/blocked_by {issue_id}` | issue dependencies REST (GA 2025-08); 422 = pair exists → `AlreadyPresent` |

Relations are mirrored *after* the body write and are best effort: a counterpart that has no GitHub issue yet is reported ("not projected yet") and rendered as text; the next render retries. `relates`, `duplicates`, `split_from`, `merged_into`, `derived_from` are text only (GitHub has no typed edge for them).

## 2. Field ownership, mode A (what this adapter reads and writes)

| Field | Owner | On GitHub | Adapter writes it? | Inbound? |
|---|---|---|---|---|
| title, body | native | issue title + rendered body | yes, whole body every render | no — human edits are overwritten on the next render (footer says so) |
| labels | GitHub, **except the `sc:` namespace** | `sc:state:<state>` (+ `sc:gated`, + `sc:goal:<slug>` per goal served) | only the `sc:` labels; everything else is preserved on PATCH | not in v1 (`node.updated{labels}` relay is a follow-up) |
| state | **native only** | label + state line in body | never (`PATCH` never carries `state`) | GitHub close/reopen → `external.state_changed` signal + re-read |
| claims / leases | native only | "Lease: holder · intent · until" line | never | — |
| covers[] | native only | count only | never | — |
| evidence / record | native only | run · stage · coverage · confidence · counts · evaluation-record link · record link | never | — |
| pinned context, summary | native | sections in the body | rendered | no |
| working notes | native only | **not rendered** | never | — |
| parent | native | sub-issue link + text | mirrored | no (an external re-parent is not applied) |
| blocks | native | dependency + text | mirrored | no |
| change ↔ PR | PR is GitHub's | sticky comment on the PR | comment only; never the PR body/labels/state | `pull_request*` webhooks → `change.external_event` |
| linked issue (opened by someone else, linked by their `ref.set`) | the opener's, except the marked section | with `adapters.github[].body_sections` on: one section between `<!-- sharedcontext:section node=tk_… -->` and `<!-- /sharedcontext:section -->` (the header line without the node marker, facts, relations, pinned context; the section's own opening marker names the node, so the opener's issue never reads as the node's own to the marker search or inbound `parse_marker`; a section marker or node marker quoted in node text is escaped as `&lt;!-- …`, so it neither closes the section, opens another, nor plants a node marker; at most 8 KiB, then cut with a link to the node). Off (the default): rendered like an issue the projector opened | body only (`PATCH {body}`); appended once at the end after a blank line, then replaced in place; restored once if the markers are removed (`section_restored`); never the title, labels, state or any byte outside the markers; a body past GitHub's 65,536 characters is an error, so the node parks | no |
| external ref | adapter | — | `ref.set{system: github, external_id: owner/repo#n, url, fields_owned: [labels]}` after the first create or a heal; `fields_owned: [body_section]` after its first section on a linked issue. With `body_sections` on, a ref signed by this lane's adapter key that records `labels` (or `body`) is an issue the projector opened; any other, including one someone else signed whatever its `fields_owned` says, is one it did not. Origin is read from this lane's **own** last `ref.set{system: github}` for the node: it must name the same issue as the folded ref and record `labels` (or `body`). A later `ref.set` someone else signs (a `blocked_by` update, say) does not turn an issue the projector opened into a linked one; only the lane's own later ref changes it. A marker search that finds the node's marker only inside a section (an earlier render's) heals the issue as linked (`fields_owned: [body_section]`), never as opened | — |
| watermark | adapter | — | `adapter.synced{direction: out, fields: [title, body, labels], external_version: updated_at}` after every write; `{direction: in, …}` after every re-read | — |

`external_version` is the entity's `updated_at` (RFC 3339) in both directions. ETags are used only as a transport optimisation (`If-None-Match`) and are not written to the log.

### Events the adapter constructs (never appends)

All events are built with `sharedcontext::work::EventBuilder`, tagged `w`/`n`/`j`/`c`/`v`, content canonical, signed by a caller-provided closure (`events::Signer`), and **returned** to the service, which validates and appends. `client_id` is deterministic per (type, node, external id, version / delivery id), so a retried write or a redelivered webhook reproduces the same client id. An exact resend has the same event id and the log answers `Duplicate`. One signed again later differs only in `created_at` (the clock at signing), so its id differs and the log refuses it `duplicate`: a GitHub redelivery, which carries the first delivery's `X-GitHub-Delivery` minutes or days later, is one. The service counts both as duplicates (`projection::append_events`), so a redelivery answers `202` with `"appended": 0, "duplicates": 1`. The idempotency entry lives 30 days by default (`store.idem_retention_days`), longer than GitHub offers a delivery for redelivery (days, not weeks). GitHub's HMAC (`X-Hub-Signature-256`) covers the body only, never the headers, so after the signature the service takes only GitHub's shapes: `X-GitHub-Event` of 1–64 characters of `[a-z0-9_]` (GitHub's event names; `projects_v2_item` has a digit) and `X-GitHub-Delivery` (a UUID) of 1–64 of `[A-Za-z0-9-]`. Anything else is refused `400` and appends nothing, so neither header can carry other text into an event's `ref`, `source.id` or client id.

- `ref.set` — after create, or when the marker search finds an issue the log has no ref for (heal).
- `adapter.synced` — after every write (`out`) and every re-read (`in`).
- `change.external_event{system: github, pr, event, head_sha?, merge_sha?, at?, ref}` — one per relevant delivery (`opened`/`reopened`/`ready_for_review` → `opened`, `synchronize` → `synchronized`, `review_requested`, review `submitted/approved` → `approved`, `closed` + `merged` → `merged` with `merge_commit_sha`, `closed` → `closed`), and a corrective one from a re-read when GitHub is ahead of the fold (merged / closed / newer head). The name is picked at runtime from `sharedcontext::work::types::KNOWN_TYPES` (falls back to `change.pr_event` on a 0.1 log; the payload parses under both).
- `external.state_changed{system, from, to, actor, reason?, ref}` — issue closed/reopened on GitHub (webhook) or found closed/open by reconcile while the fold disagrees.

## 3. Runtime shape

1. **Service → adapter (out).** On every fold change the service hands `Debouncer::schedule(view, now)`; a timer calls `due(now)` and `Projector::project(view)` for each. One projection = at most one search, one read, one write, plus relation calls. The outcome's `events` go to `append`.
2. **GitHub → adapter (in).** The webhook endpoint builds a `Delivery` and calls `WebhookHandler::handle`; on `Ok` it answers 2XX and enqueues `outcome.events` for append and `outcome.rereads` for `inbound::reread(client, author, job, known)` where `known` comes from the fold (`refs.github.synced.external_version`, `head_sha`, `pr_status`). On `Err(BadSignature)` it answers 401 and appends nothing (the service counts the delivery as dropped, `bad_signature`).
3. **Reconcile.** On a period (`adapters.reconcile_s`, 900 s by default, and at startup) `reconcile::reconcile(&projector, &views)` walks the projected nodes; the report's events go to `append`.

Limits built in: a token bucket for content-creating calls (default 60/min, GitHub's secondary limit is ~80/min and 500/h), `Retry-After` honoured on 403/429, `x-ratelimit-remaining: 0` → sleep until `x-ratelimit-reset` (capped), `max_retries` then `GhError::Limited`. Reads are not bucketed (primary limit: 5,000–12,500 points/h per installation). Search is the scarce call (30/min): it runs only for nodes without a ref and not created by this process.

## 4. State carrier: labels now, single-select field when available

The preferred carrier is a **single-select org issue field**: one value at a time, no label soup. v1 uses labels because org issue fields have no stable REST write path for apps yet and Projects v2 fields are GraphQL-only (§6). When a field is adopted, `render::state_labels` becomes the fallback and `fields_owned` in `ref.set` records the choice (`["state_field"]` instead of `["labels"]`).

## 4a. Goals: MIRROR

GitHub has no goal object, so `capabilities()` declares `goals = "mirror"`, `goals_as =
"label:sc:goal:<slug>"`. A goal node is **not** projected (`Projector::project` → `Skipped`, no API
call). Every issue that serves a goal — directly or through its parent tree (`goals[]` in the node
view) — carries `sc:goal:<slug>` in the adapter-owned `sc:` namespace (merged like the state label;
labels outside the namespace untouched) and a `**Serves goals:** \`slug\` (state, weight w)` body
line. The slug is core's `goals::slug` (ASCII letters/digits lowercased, other runs → `-`, ≤ 40
bytes), so the label stays ≤ 48 characters (GitHub caps at 50). Labels stay after the goal closes:
they record what the work served; filter on `sc:goal:<slug>` to see a goal's work in GitHub.

## 5. Idempotency and the marker

Every rendered body starts with `<!-- sharedcontext:node=tk_… -->`. Before a create the projector (a) checks the log's `refs.github`, (b) its own memory of issues it created in this process, (c) the search API. Only when all three miss does it `POST`. The window that remains is a crash **after** `POST` and **before** the returned `ref.set` is appended, combined with the search index not yet having the new issue (GitHub search is eventually consistent, typically seconds): a restart inside that window could create a second issue. Mitigations: append the projector's events before acknowledging the debounce slot; run reconcile at startup; and the issue `closed` webhook relays a stray duplicate's marker so it can be found and merged by a steward. The window is accepted: a crash between create and `ref.set` is healed by the next search.

## 6. What mode B would change

Mode B (BYO tracker is truth, thin native shadow) is **not** in this crate. It would add: inbound `issues.*` relay as `node.created{origin: adapter}` / `node.updated` signed by the adapter key for title/body/labels/parent/blocks; `external_state` as the human workflow state with `done(unverified)` until evidence; `X-GitHub-Delivery` as `client_id`; a poll loop for relations (no `issue_dependencies` ordering guarantees); and the render would shrink to a comment/badge (lease, evidence, record link) instead of owning the body. Claims, covers, evidence and working notes stay native in both modes.

## 7. Deliberately not done

- **Copilot coding-agent assignment** (`copilot-swe-agent[bot]`, `POST /agents/...`): accepts user-to-server tokens only; an app installation cannot delegate. Out of scope for v1.
- **Projects v2 fields** (Status single-select, iteration, custom fields): GraphQL only (`updateProjectV2ItemFieldValue`); no REST. Not in v1; the state label is the stand-in.
- **Org issue types / issue fields**: not written; could carry `kind` and `state` later.
- **Inbound label relay** (`node.updated{labels}` from `issues.labeled/unlabeled`): straightforward follow-up once the policy row exists.
- **Assignee ↔ lease**: GitHub assignee is not a lease; not mirrored either way.
- **Deleting / transferring issues**: never.
- **PR body or PR labels**: never touched; the change projection is a comment.

## 8. Tests

`cargo test -p sharedcontext --lib github::` and `cargo test -p sharedcontext --test 'github_*'` — unit (marker, ISO dates, label merge, client ids, HMAC, RFC 3339, token bucket, backoff headers, debounce) + integration: `golden_render` (every fixture node + snapshots in `tests/github/snapshots/`, regenerate with `UPDATE_SNAPSHOTS=1`), `outbound` (create, retry-no-double-create, heal, update with label merge, conditional read, relations, Retry-After, limit exhaustion, change comment, capabilities), `inbound` (bad signature, every PR/review/issue payload, ignored payloads, redelivery → same id, out-of-order delivery corrected by re-read, open-PR re-read, issue re-read), `reconcile` (in-sync, stale external edit, external close drift, fold moved, skipped history), `app_auth` (the JWT verifies with the app's public key, one mint kept until 50 min then re-minted, an earlier `expires_at` brings it forward and an expired one is refused, a 401 re-mints once and a second 401 is returned, a failed mint keeps nothing, PKCS#8 and bad ids refused; the key is a throwaway made when the tests run, `tests/common/test_rsa.rs`).

The golden snapshots are rendered from `fixtures/expected-state.json` (the fold fixture, 48 nodes, kind 7411, tag `w`, no `claimed` state — a claim is the `Lease:` line on a `ready` node). A regenerated fixture changes the snapshots — accept with `UPDATE_SNAPSHOTS=1` after eyeballing the diff.
