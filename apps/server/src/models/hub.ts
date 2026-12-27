import { InvalidSignIn, checkToken, parseBaseUrl } from "../agent-auth/profiles.ts";
import type { Secrets } from "../settings.ts";
import { hopByHop, modelError, modelTooLarge, modelsPath, peerRequestBytes } from "../vm/peer-agent.ts";

/** The user's CLIProxyAPI, by its address without /v1. */
interface SavedHub {
  url: string;
  key: string;
  /** See `ModelHub.connection`. */
  connection?: string;
}

const secretName = "models.hub";

/** All a VM may ask of the hub. Its key also opens the hub's own management API. */
const allowed = new Set(["GET /v1/models", "POST /v1/messages", "POST /v1/messages/count_tokens", "POST /v1/responses", "POST /v1/responses/compact"]);

/** `fetch` sets the length, and asks for the encodings it can undo. The rest is between the VM and VM Bridge. */
const ownHeaders = ["host", "cookie", "origin", "authorization", "x-api-key", "content-length", "accept-encoding", "expect"];

/** The headers to pass on: without those for one connection only, which `Connection` can name more of, and `others`. */
function passedOn(headers: Headers, others: string[]) {
  const named = (headers.get("connection") ?? "").toLowerCase().split(",").map((name) => name.trim());
  const dropped = new Set([...hopByHop, ...named, ...others]);
  return new Headers([...headers].filter(([name]) => !dropped.has(name)));
}

/** JSON can spell the key in several ways, so it is written anew first, which leaves one. */
function withoutKey(text: string, key: string) {
  let plain = text;
  try {
    plain = JSON.stringify(JSON.parse(text));
  } catch {}
  return plain.replaceAll(JSON.stringify(key).slice(1, -1), "[hidden]").replaceAll(key, "[hidden]");
}

const disconnected = "CLIProxyAPI was disconnected or replaced in VM Bridge. Start the agent again.";
const refuse = (status: number, message: string) => Response.json(modelError(message), { status });
export const modelDisconnected = (status: 403 | 410) => refuse(status, disconnected);

/**
 * One CLIProxyAPI that Claude and Codex on the VMs use in place of a sign-in for each. VM Bridge makes the requests, so
 * the hub can be one only this computer reaches, and its key never goes to a VM.
 */
export class ModelHub {
  onChange: () => void = () => {};
  /** Counts the connects and disconnects, so one that is overtaken while it checks the address saves nothing. */
  private changes = 0;
  /** Ends the requests that run, which a replacement leaves to finish at the hub they went to. */
  private connected = new AbortController();

  constructor(private readonly secrets: Pick<Secrets, "get" | "set">) {}

  private saved(): SavedHub | undefined {
    const saved = this.secrets.get(secretName);
    return saved === undefined ? undefined : (JSON.parse(saved) as SavedHub);
  }

  /** What the dashboard shows. The key never leaves the server. */
  info() {
    const saved = this.saved();
    return saved ? { url: saved.url } : null;
  }

  /** A new key for the same address keeps it. Another address or a disconnect invalidates even requests still uploading on a VM. */
  connection() {
    const saved = this.saved();
    // Older connections used the VM id alone. Keep those agents working until it changes.
    return saved && (saved.connection ?? "");
  }

  /** Checks the address and key by listing the models, then saves them in place of any before. */
  async connect(address: string, key: string) {
    const change = ++this.changes;
    const parsed = new URL(parseBaseUrl(address));
    const url = `${parsed.origin}${parsed.pathname}`.replace(/\/+$/, "").replace(/\/v1$/, "");
    // The relay follows no redirects, so an address that needs one is refused here.
    const response = await checkToken(`${url}/v1/models`, { authorization: `Bearer ${key}` }, parsed.host, `${parsed.host} has no list of models at that address.`, "manual");
    if (response.status === 403) throw new InvalidSignIn(`${parsed.host} answered 403.`);
    const list = response.status === 200 ? ((await response.json().catch(() => null)) as { data?: unknown } | null) : null;
    if (!Array.isArray(list?.data)) throw new InvalidSignIn(`${parsed.host} did not answer with a list of models.`);
    if (change !== this.changes) throw new InvalidSignIn("CLIProxyAPI was connected or disconnected again meanwhile, so this address was not saved.");
    const connection = this.info()?.url === url ? this.connection() : undefined;
    this.secrets.set(secretName, JSON.stringify({ url, key, connection: connection ?? crypto.randomUUID() } satisfies SavedHub));
    this.onChange();
  }

  disconnect() {
    this.changes++;
    this.secrets.set(secretName, null);
    this.connected.abort(new Error(disconnected));
    this.connected = new AbortController();
    this.onChange();
  }

  /** Passes a VM's request under `modelsPath` on to the hub, and streams the answer back. */
  async handle(request: Request): Promise<Response> {
    // Codex tries a WebSocket first. This answer sends it to plain requests at once, where others make it try again.
    if (request.headers.has("upgrade")) return refuse(426, "Use plain HTTP requests.");
    const { pathname, search } = new URL(request.url);
    // `URL` has resolved any dot segments. The path sent on is one of the list, never the VM's own spelling.
    const path = pathname.slice(modelsPath.length);
    if (!pathname.startsWith(modelsPath) || !allowed.has(`${request.method} ${path}`)) return refuse(404, "VM Bridge does not pass this request on to CLIProxyAPI.");
    const hub = this.saved();
    if (!hub) return modelDisconnected(410);
    const { signal } = this.connected;
    if (Number(request.headers.get("content-length")) > peerRequestBytes) return refuse(413, modelTooLarge);
    const chunks: Uint8Array[] = [];
    let size = 0;
    try {
      await request.body?.pipeTo(new WritableStream<Uint8Array>({
        write(chunk) {
          size += chunk.length;
          if (size > peerRequestBytes) throw new Error(modelTooLarge);
          chunks.push(chunk);
        },
      }), { signal });
    } catch (error) {
      if (signal.aborted) return modelDisconnected(410);
      if (size > peerRequestBytes) return refuse(413, modelTooLarge);
      throw error;
    }
    const body = request.method === "POST" ? Buffer.concat(chunks) : undefined;
    const headers = passedOn(request.headers, ownHeaders);
    headers.set("authorization", `Bearer ${hub.key}`);
    let response: Response;
    let error: string | undefined;
    try {
      // Bun gives up after 5 minutes without a byte, which a model can take to think.
      response = await fetch(`${hub.url}${path}${search}`, {
        method: request.method, headers, body, redirect: "manual", signal: AbortSignal.any([request.signal, signal]), timeout: false,
      });
      // It can name the key it got.
      if (response.status >= 400) error = withoutKey(await response.text(), hub.key);
    } catch {
      if (signal.aborted) return modelDisconnected(410);
      return refuse(502, "VM Bridge could not reach CLIProxyAPI. Check that it runs.");
    }
    if (response.status >= 300 && response.status < 400) {
      await response.body?.cancel();
      return refuse(502, "CLIProxyAPI sends requests to another address. Connect it again in VM Bridge with that one.");
    }
    // `fetch` has undone the encoding.
    const answer = passedOn(response.headers, ["content-encoding", "content-length"]);
    for (const [name, value] of [...answer]) if (value.includes(hub.key)) answer.delete(name);
    return new Response(error ?? response.body, { status: response.status, headers: answer });
  }
}
