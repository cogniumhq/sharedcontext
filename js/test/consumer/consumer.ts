// Type-checks the built package as a consumer sees it, with the ES2022 library alone (no DOM, no
// Node types), as in a Worker: run by `npm test` (`tsc -p test/consumer`). Not emitted, not run.
import {
  SharedcontextClient,
  canonicalContent,
  eventTemplate,
  validate,
  type Appended,
  type ContentByType,
  type EventTemplate,
  type NodeCreated,
  type SharedcontextSigner,
  type SignedEvent,
} from "@sharedcontext/sdk";

declare const signer: SharedcontextSigner;

export async function example(): Promise<Appended> {
  const client = new SharedcontextClient({ baseUrl: "https://work.example.test", token: "t" });
  const created: NodeCreated = { kind: "task", title: "a task", labels: ["x"] };
  const t: EventTemplate = eventTemplate({
    pubkey: signer.pubkey,
    createdAt: 1,
    type: "node.created",
    project: "pj_1",
    clientId: "c1",
    node: "tk_1",
    content: { ...created, estimate: "M", body: undefined },
  });
  // @ts-expect-error a node kind the contract does not have
  eventTemplate({ pubkey: "", createdAt: 1, type: "node.created", project: "p", clientId: "c", node: "n", content: { kind: "story" } });
  const moved: ContentByType["state.transitioned"] = { from: "backlog", to: "ready" };
  canonicalContent(moved);
  const ok: boolean = validate("content.schema.json#/$defs/node.created", created).valid;
  validate("sharedcontext-directory-1/members.schema.json", { members: [] });
  // @ts-expect-error a schema file the package does not ship
  validate("content.schema.jsn", created);
  const signed: SignedEvent = await signer.sign(t);
  const view = await client.state("tk_1");
  const page = await client.subscribe(0, { node: "tk_1" });
  void [ok, signed, view?.state, page.events[0]?.w];
  return client.write(signer, t);
}
