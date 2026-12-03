// The wire constants of sharedcontext/1, each the same as the Rust core's (test/constants.test.mjs
// reads them from crates/sharedcontext/src and compares).

/** The contract this package implements. */
export const CONTRACT = "sharedcontext/1";

/** The one Nostr kind of every work event (`signed::TICKET_KIND`). */
export const TICKET_KIND = 7411;

/** The schema major every event carries in its `v` tag (`signed::SCHEMA_MAJOR`). */
export const SCHEMA_MAJOR = "1";

/** The type tag: `w`, the event type, such as `node.created` (`signed::TYPE_TAG`). */
export const TYPE_TAG = "w";

/** The `c` tag (client id) bound, in UTF-8 bytes (`signed::CLIENT_ID_MAX`). */
export const CLIENT_ID_MAX = 64;

/** How far `created_at` may lie after the log's receipt time, in seconds (`signed::FUTURE_SKEW_S`). */
export const FUTURE_SKEW_S = 900;

/** The bound on a node's `body` and a note's `text`, in UTF-8 bytes (`work::MAX_BODY_BYTES`). */
export const MAX_BODY_BYTES = 16 * 1024;

/**
 * The deepest nesting of arrays and objects the core parses in an event's content: its JSON
 * parser stops at 128 levels, so 127 is the most that is accepted.
 */
export const MAX_CONTENT_DEPTH = 127;
