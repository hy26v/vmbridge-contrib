// `vb codex`: the user's own Codex app, on the Codex server VM Bridge runs on a VM. Each connection is one WebSocket
// relayed as it is, so this knows nothing of what they say to each other but the prompts.
import type { Clients } from "../auth/clients.ts";
import type { Fleet } from "../fleet.ts";
import type { Store } from "../store.ts";
import type { Traffic } from "../traffic.ts";
import { authenticate, issueSession } from "./opencode-auth.ts";
import { closeAtExpiry } from "./opencode.ts";
import { projectPassword, type LaunchAgent, type LaunchTarget } from "./opencode-launch.ts";
import { previewRelay } from "./preview.ts";
import type { RelayUpgrade, Viewer } from "./relay.ts";

/** One address for every worktree: the signed session says which, so an address cannot be changed to reach another. */
export const codexSocketPath = "/api/vmbridge/codex/socket";

/** A thread's id. It becomes an argument of the app on the user's computer when they open the worktree again. */
const threadId = /^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;

const modelMethods = new Set(["turn/start", "turn/steer", "review/start", "thread/compact/start", "thread/goal/set", "thread/realtime/start"]);

interface CodexRequest {
  method?: unknown;
  params?: { threadId?: unknown; outputSchema?: unknown; input?: { type?: unknown; text?: unknown }[] };
}

function requestFrame(data: Parameters<Viewer["received"]>[0]): CodexRequest | null {
  try {
    return JSON.parse(typeof data === "string" ? data : new TextDecoder().decode(data));
  } catch {
    return null;
  }
}

/** The thread and text of a prompt the app sends, or null for anything else it does. */
function prompt(request: CodexRequest | null) {
  const params = request?.params;
  // The app has Codex name a thread in a turn of its own, which asks for JSON as no prompt does.
  if (request?.method !== "turn/start" || typeof params?.threadId !== "string" || !threadId.test(params.threadId) || params.outputSchema) return null;
  const said = Array.isArray(params.input) && params.input.find((item) => item?.type === "text")?.text;
  return { sessionId: params.threadId, text: typeof said === "string" ? said : null };
}

export class CodexGateway implements LaunchAgent {
  readonly label = "Codex";
  private readonly relays = new Set<{ projectId: string; vmId: string; clientId: string; end(code: number, reason: string): void }>();

  constructor(
    private readonly store: Store,
    private readonly fleet: Fleet,
    private readonly traffic: Traffic,
    private readonly clients: Pick<Clients, "valid">,
  ) {
    const end = (which: { projectId?: string; vmId?: string }, reason: string) => {
      for (const relay of this.relays) if (relay.vmId === which.vmId || relay.projectId === which.projectId) relay.end(1001, reason);
    };
    fleet.on("offline", (vmId) => end({ vmId }, "The VM went to sleep"));
    store.on("openCodeRevoked", (projectId) => end({ projectId }, "Project access changed"));
  }

  start(vmId: string, detail: (text: string) => void) {
    return this.fleet.codex(vmId, detail);
  }

  address({ projectId, vmId, name, clientId }: LaunchTarget) {
    return { path: codexSocketPath, password: issueSession(projectPassword(this.store, projectId), projectId, { vmId, name }, clientId) };
  }

  /** Ends the connections of devices that were removed or whose sign-in expired. */
  checkDevices() {
    for (const relay of this.relays) if (!this.clients.valid(relay.clientId)) relay.end(1008, "Device removed");
  }

  /** The app's socket. It opens at once and what the app sends waits, as a sleeping VM can take a minute to answer. */
  fetch(request: Request, relay: RelayUpgrade): Response | undefined {
    const session = authenticate(this.store, null, request.headers.get("authorization")?.match(/^Bearer (.+)$/)?.[1] ?? "");
    // A session outlasts its device's sign-in, so the device must still be paired.
    const clientId = session?.clientId;
    if (!clientId || !this.clients.valid(clientId)) return Response.json({ error: "unauthorized" }, { status: 401 });
    // The worktree must still be there, on a VM the project still has.
    const worktree = session.worktree && this.store.openCodeWorktrees(session.projectId).find((row) => row.name === session.worktree?.name);
    if (!worktree || worktree.agent !== "codex" || worktree.vmId !== session.worktree?.vmId || !this.store.project(session.projectId)?.vms.some((entry) => entry.vmId === worktree.vmId)) {
      return Response.json({ error: "unauthorized" }, { status: 401 });
    }
    const { projectId, vmId, name } = worktree;
    // Counts only what the VM sends, as what the app sends may never reach it. Codex answers what it gets.
    const passed = this.traffic.session({ operation: "Codex session", clientId, vmId });
    const leaving = new AbortController();
    const models = { asked: false, fallback: false };
    const stream = {
      projectId,
      vmId,
      clientId,
      ...previewRelay(
        () => this.connect(vmId, leaving.signal, models),
        () => {
          setTimeout(() => leaving.abort(), this.fleet.leaveMs);
          cancelExpiry?.();
          this.relays.delete(stream);
        },
      ),
    };
    const cancelExpiry = closeAtExpiry(session.expires, () => stream.end(1001, "Session expired"));
    this.relays.add(stream);
    const upgraded = relay(request, {
      ...stream.viewer,
      opened: (socket) =>
        stream.viewer.opened({
          // Bun answers 0 for a frame it dropped, once 16 MiB wait for a slow connection. The app catches up when it
          // connects again, but never learns of a frame missing in the middle.
          send: (data) => {
            passed();
            if (socket.send(data) === 0) stream.end(1013, "Too slow");
          },
          close: (code, reason) => socket.close(code, reason),
        }),
      received: (data) => {
        const frame = requestFrame(data);
        if (typeof frame?.method === "string" && modelMethods.has(frame.method)) {
          models.asked = true;
          if (models.fallback) {
            if (!this.fleet.backend(vmId)) return stream.end(1011, "Unavailable");
            models.fallback = false;
          }
        }
        stream.viewer.received(data);
        // A prompt counts as use of the VM. The rest does not, as the app asks for its usage limits every minute.
        const use = prompt(frame);
        if (!use) return;
        this.fleet.touch(vmId);
        this.store.touchOpenCodeWorktree(projectId, name, use);
      },
    });
    if (upgraded !== null) return upgraded;
    stream.end(1011, "");
    return Response.json({ error: "websocket_required" }, { status: 400 });
  }

  /** A socket to Codex on the VM, waking the VM and starting Codex when it does not answer. */
  private async connect(vmId: string, leaving: AbortSignal, models: { asked: boolean; fallback: boolean }) {
    // The way to the model hub opens only once T3 answers.
    const vm = this.store.vm(vmId);
    if (vm && this.fleet.tunnels.modelSecrets(vm)) {
      try {
        await this.fleet.ensure(vmId, leaving);
      } catch (error) {
        models.fallback = true;
        const socket = leaving.aborted || models.asked ? null : await this.runningSocket(vmId);
        if (socket) return socket;
        throw error;
      }
    }
    const socket = await this.runningSocket(vmId);
    if (socket) return socket;
    await this.fleet.machine(vmId, undefined, leaving);
    await this.fleet.codex(vmId);
    return this.fleet.codexSocket(vmId);
  }

  private async runningSocket(vmId: string) {
    const socket = this.fleet.machineReady(vmId) ? await this.fleet.codexSocket(vmId).catch(() => null) : null;
    if (socket) this.fleet.touch(vmId);
    return socket;
  }
}
