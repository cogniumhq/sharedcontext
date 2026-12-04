// @sharedcontext/sdk: the sharedcontext/1 work contract for JavaScript and TypeScript.

export {
  CLIENT_ID_MAX,
  CONTRACT,
  FUTURE_SKEW_S,
  MAX_BODY_BYTES,
  MAX_CONTENT_DEPTH,
  SCHEMA_MAJOR,
  TICKET_KIND,
  TYPE_TAG,
} from "./constants.js";
export {
  CanonicalJsonError,
  canonicalContent,
  canonicalJson,
  compareUtf8,
  formatFloat,
  isCanonicalContent,
  isWellFormed,
  utf8,
  utf8Length,
  type Json,
  type JsonInput,
} from "./canonical.js";
export {
  TemplateError,
  eventId,
  eventTemplate,
  nodeTagOptional,
  serializeNip01,
  sha256Hex,
  signEvent,
  verifyEvent,
  verifyShape,
  type EventTemplate,
  type SharedcontextSigner,
  type SignedEvent,
  type StoredEvent,
  type TemplateInput,
} from "./event.js";
export {
  AUTH_REASONS,
  ENVELOPE_REASONS,
  KNOWN_REASONS,
  REJECT_REASONS,
  TOOL_REASONS,
  knownCode,
  type EnvelopeReason,
  type RejectReason,
} from "./reasons.js";
export {
  DIRECTORY_SCHEMA_FILES,
  SCHEMA_FILES,
  checkEvent,
  checkStoredEvent,
  contentTypes,
  schemaDocument,
  schemaText,
  validate,
  type DirectorySchemaFile,
  type SchemaFile,
  type ValidationResult,
} from "./schema.js";
export {
  DEFAULT_TIMEOUT_MS,
  SharedcontextClient,
  SharedcontextRefused,
  SharedcontextUnavailable,
  type FetchLike,
  type FetchResponseLike,
  type SharedcontextClientOptions,
} from "./client.js";
export type * from "./types.js";
export * from "./generated/content.js";
