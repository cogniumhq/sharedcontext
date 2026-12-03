// The few runtime globals this package uses, declared here so it compiles against the ES2022
// library alone: no DOM and no Node types. Every runtime the package supports (Node 20 and later,
// browsers, Cloudflare Workers, Deno, Bun) has them. Not emitted, and no public type names them,
// so a consumer needs none of these declarations either (test/consumer checks that).

declare function setTimeout(handler: () => void, ms: number): unknown;
declare function clearTimeout(handle: unknown): void;

declare class AbortController {
  readonly signal: unknown;
  abort(): void;
}

declare var crypto: {
  readonly subtle: {
    digest(algorithm: "SHA-256", data: Uint8Array): Promise<ArrayBuffer>;
  };
};

interface GlobalFetchResponse {
  readonly ok: boolean;
  readonly status: number;
  text(): Promise<string>;
}

declare function fetch(
  url: string,
  init: { method: string; headers: Record<string, string>; body: string; signal?: unknown },
): Promise<GlobalFetchResponse>;
