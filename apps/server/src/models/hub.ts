import { InvalidSignIn, checkToken, parseBaseUrl } from "../agent-auth/profiles.ts";
import type { Secrets } from "../settings.ts";
import { hopByHop, modelError, modelTooLarge, modelsDisconnected, modelsPath, peerRequestBytes } from "../vm/peer-agent.ts";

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

/** `URL` has written the host in its usual form. */
function canSendCredentials({ protocol, hostname }: URL) {
  return protocol === "https:" || (protocol === "http:" && /^(localhost|127(\.\d+){3}|\[::1\])$/.test(hostname));
}

const maxErrorBytes = 1024 * 1024;

async function readUpTo(body: ReadableStream<Uint8Array> | null, limit: number, signal: AbortSignal) {
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    await body?.pipeTo(new WritableStream<Uint8Array>({
      write(chunk) {
        size += chunk.length;
        if (size > limit) throw new Error("Too long.");
        chunks.push(chunk);
      },
    }), { signal });
  } catch (error) {
    if (size > limit) return undefined;
    throw error;
  }
  return Buffer.concat(chunks);
}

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

const refuse = (status: number, message: string) => Response.json(modelError(message), { status });
export const modelDisconnected = (status: 403 | 410) => refuse(status, modelsDisconnected);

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

  constructor(
    private readonly secrets: Pick<Secrets, "get" | "set">,
    private readonly errorTimeoutMs = 10_000,
  ) {}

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
    if (!canSendCredentials(parsed)) throw new InvalidSignIn("Use https:// for CLIProxyAPI unless the address is localhost or a loopback IP.");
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
    this.connected.abort(new Error(modelsDisconnected));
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
    if (!canSendCredentials(new URL(hub.url))) return refuse(403, "Reconnect CLIProxyAPI in VM Bridge using HTTPS or a loopback address.");
    const { signal } = this.connected;
    if (Number(request.headers.get("content-length")) > peerRequestBytes) return refuse(413, modelTooLarge);
    let sent: Buffer | undefined;
    try {
      sent = await readUpTo(request.body, peerRequestBytes, signal);
    } catch (error) {
      if (signal.aborted) return modelDisconnected(410);
      throw error;
    }
    if (!sent) return refuse(413, modelTooLarge);
    const body = request.method === "POST" ? sent : undefined;
    const headers = passedOn(request.headers, ownHeaders);
    headers.set("authorization", `Bearer ${hub.key}`);
    const ended = AbortSignal.any([request.signal, signal]);
    let response: Response;
    try {
      // Bun gives up after 5 minutes without a byte, which a model can take to think.
      response = await fetch(`${hub.url}${path}${search}`, {
        method: request.method, headers, body, redirect: "manual", signal: ended, timeout: false,
      });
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
    if (response.status < 400) return new Response(response.body, { status: response.status, headers: answer });
    const error = await readUpTo(response.body, maxErrorBytes, AbortSignal.any([ended, AbortSignal.timeout(this.errorTimeoutMs)])).catch(() => undefined);
    if (signal.aborted) return modelDisconnected(410);
    // It can name the key it got, so it goes on only as a whole.
    if (error) return new Response(withoutKey(error.toString(), hub.key), { status: response.status, headers: answer });
    answer.set("content-type", "application/json");
    return new Response(JSON.stringify(modelError("CLIProxyAPI answered with an error that VM Bridge could not read.")), { status: response.status, headers: answer });
  }
}
