# `sharedcontext-directory/1`: the directory contract over HTTP

The directory is the system of record for an org's members: people and agents, each agent with one
human sponsor. Sharedcontext reads it through the directory port (`directory::Directory`) and
never writes to it. This contract is how any directory serves that read over HTTP, so that one
generic client (`directory::http::HttpDirectory`, cargo feature `directory-http`, on in every
`service` build) reads them all. A directory joins by serving these routes, or through a shim that
does.

The JSON Schemas (2020-12) ship with the crate, at a stable path:

| File | What it describes |
|---|---|
| `contracts/sharedcontext-directory-1/members.schema.json` | a member page (`$id` `urn:sharedcontext-directory:1:members`) |
| `contracts/sharedcontext-directory-1/memberships.schema.json` | a membership page (`$id` `urn:sharedcontext-directory:1:memberships`) |
| `contracts/sharedcontext-directory-1/examples/*.json` | example pages; the client's tests validate them against the schemas and read them |

The same texts are the constants `directory::http::MEMBERS_SCHEMA` and `MEMBERSHIPS_SCHEMA`.

## Base URL

Configured, and the paths below are relative to it. It names the version:
`https://id.example.org/sharedcontext-directory/v1`. The client drops a trailing slash.

## Routes

### `GET {base}/orgs/{org_id}/members?limit={n}[&cursor={c}]` (required)

`200 application/json`:

```json
{"members": [Member, ...], "next_cursor": "opaque" | null}
```

A **Member** is the core's `DirectoryMember` shape:

| Field | Required | Values |
|---|---|---|
| `member_id` | yes | non-empty; stable for the member's life |
| `org_id` | yes | the org of the request |
| `user_id` | yes | the user behind a person; may be empty for an agent |
| `kind` | yes | `person` · `agent` |
| `role` | yes | `owner`, `admin`, `member`, a custom role, or several comma-separated; empty reads as `member` |
| `title` | no | |
| `lifecycle` | yes | `active` · `paused` · `retired` |
| `sponsor_member_id` | agents: yes | the sponsoring member |
| `teams` | yes | team ids |
| `keys` | yes | `[{pubkey, custody, revoked_at?}]`: `pubkey` 64 lowercase hex (x-only); `custody` `self` (the member holds it) or `directory` (the directory holds it and signs with it); revoked keys are listed with `revoked_at` (RFC 3339); at most one unrevoked |
| `sponsor_active` | no | agents: the directory's own view of the sponsor (read for drift only) |

Optional fields are best omitted; a client accepts `null` for them too.

**Paging.** The client sends `limit` (the service's `directory.page_size`, 1 to 500) on every page
and follows `next_cursor` (sent back as `cursor`, percent-encoded) until it is `null`, empty or
absent. The cursor is opaque. A repeated cursor fails the read; so do more pages than the client's
`max_pages`. A server may answer a cursor issued for another org `400`.

**Complete or error.** The pages together are the org's complete listing, or the server answers
an error: never a silently partial listing. The reading side treats a member missing from a
listing as gone from the org and drafts its retirement, so a short list is never safe. The client
keeps the same rule: a failed page, a body off the schema, a member listed twice or a member of
another org fails the whole read.

### `GET {base}/users/{user_id}/memberships?limit={n}[&cursor={c}]` (optional)

`200`: `{"memberships": [{org_id, member_id, kind, role, lifecycle}], "next_cursor"}`, paged and
complete like the member listing. `404` or `501` on this route means the directory does not
offer it.

## Auth

`Authorization: Bearer <token>`. How the token is issued and scoped is the directory's business;
for the service's directory loop it should read one org's member listing and nothing else. The
client never prints the token (`Debug` shows `[redacted]`) and follows no redirect, so the token
goes only to the base URL.

## Errors

| Answer | Client error (`DirectoryError`) |
|---|---|
| `401`, `403` | `Unauthorized(status)` |
| `404` on the member listing (unknown org) | `NotFound` |
| `404`, `501` on the memberships route | `Unsupported("memberships")` |
| any other non-2xx (including a redirect) | `Http(status, first 200 characters of the body)` |
| a 2xx body that does not match the schema, a repeated cursor, too many pages, a member twice | `Decode` |
| members of another org in the listing | `WrongOrg` |
| no answer (DNS, TLS, timeout) | `Transport` |

## Versioning

The contract name and the path segment `v1`. A client ignores fields it does not know, so adding
a field is not a version change. Removing or renaming a field, or changing a value set or a
status's meaning, is `v2`.

## Using it in the service

```json
"directory": {
  "enabled": true,
  "kind": "http",
  "base_url": "https://id.example.org/sharedcontext-directory/v1",
  "org_id": "org_a",
  "token_file": "keys/directory.token",
  "page_size": 200,
  "max_pages": 1000,
  "timeout_s": 15,
  "member_read": true
}
```

The core's own binary reads such a section with no composer code. `member_read` is the operator's
statement that the token is scoped to the org's member listing: the contract carries no credential
kind, so the generic client cannot check it (a composed client may). See the runbook, §3 and §12.
