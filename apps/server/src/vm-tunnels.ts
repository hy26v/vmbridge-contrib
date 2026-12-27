import { keyAuthJson, type AgentSecrets } from "./agent-auth/profiles.ts";
import { hashToken } from "./auth/tokens.ts";
import type { Fleet } from "./fleet.ts";
import { openLoopback } from "./gateway/loopback.ts";
import { OpenBytes, type ModelRoute } from "./gateway/peer-channel.ts";
import type { McpProxy } from "./mcp/proxy.ts";
import type { McpServers } from "./mcp/servers.ts";
import { modelDisconnected, type ModelHub } from "./models/hub.ts";
import type { Box } from "./providers/types.ts";
import type { Store, VmRow } from "./store.ts";
import type { Backend } from "./vm/backend.ts";
import { modelsPath } from "./vm/peer-agent.ts";
import type { VmMcpServer } from "./vm/skills.ts";

/** How long a VM's connect waits for its tunnel, so a turn that starts at once finds what is behind it. */
const openMs = 10_000;

/**
 * The port on a VM's loopback where its agents reach MCP servers and the model hub. Always the same for a VM, as it is
 * in the agents' settings. Below the ports of linked environments (see bun/peer-routes.ts).
 */
export const tunnelPort = (vmId: string) => 21_000 + (parseInt(hashToken(vmId).slice(0, 8), 16) % 1_000);

interface Tunnel {
  backend: Backend;
  lifetime: AbortController;
  models: ModelRoute;
  openedAt?: number;
}

const isModelPath = (pathname: string) => pathname.startsWith(`${modelsPath}/`);

/**
 * A port on every awake VM's loopback that leads back to VM Bridge, over a connection VM Bridge opens. So it works with
 * every provider, and when VM Bridge has no address a VM could reach.
 */
export class VmTunnels {
  private readonly open = new Map<string, Tunnel>();
  /** The next try for a VM whose tunnel did not open or dropped. */
  private readonly timers = new Map<string, ReturnType<typeof setTimeout>>();
  /** Model requests can outlive a tunnel, so a reconnect must share the same budget. */
  private readonly modelBytes = new Map<string, OpenBytes>();
  private closed = false;

  constructor(
    private readonly fleet: Fleet,
    private readonly servers: McpServers,
    private readonly proxy: McpProxy,
    private readonly models: ModelHub,
    private readonly store: Store,
  ) {
    // Nothing to do when the wake opened it already. A try that failed before the VM counted as awake was the only one.
    fleet.on("awake", (vmId) => this.reconnect(vmId));
    fleet.on("offline", (vmId) => this.stop(vmId));
    fleet.on("distrusted", (vmId) => this.stop(vmId));
  }

  /** A repository kept separate gets nothing of the user's, and one with limited internet must not get out this way. */
  private allowed(own: VmRow["own"] | undefined) {
    return !own?.separate && !own?.internet;
  }

  /** What the agents' settings on a VM name. Other users of a machine reach its loopback too, but not without the token. */
  entries(vmId: string): VmMcpServer[] {
    if (!this.allowed(this.store.vm(vmId)?.own)) return [];
    const token = this.mcpToken(vmId);
    return this.servers.names().map((name) => ({ name, url: `http://127.0.0.1:${tunnelPort(vmId)}/mcp/${name}`, token }));
  }

  /** How Claude and Codex reach the hub on an eligible VM. */
  modelSecrets({ id, own }: Pick<VmRow, "id" | "own">): AgentSecrets | undefined {
    if (!this.allowed(own)) return undefined;
    const token = this.modelToken(id);
    if (!token) return undefined;
    const url = `http://127.0.0.1:${tunnelPort(id)}${modelsPath}`;
    return { anthropicAuthToken: token, anthropicBaseUrl: url, codexAuthJson: keyAuthJson(token), codexApiKey: token, codexBaseUrl: `${url}/v1`, ownModelKey: true };
  }

  modelsReady(vmId: string) {
    const tunnel = this.open.get(vmId);
    return tunnel?.openedAt !== undefined && tunnel.models.authorizationHash !== null && tunnel.backend === this.fleet.backend(vmId);
  }

  private mcpToken(vmId: string) {
    return this.store.encryption.fingerprint(`mcp ${vmId}`);
  }

  private modelToken(vmId: string) {
    const connection = this.models.connection();
    if (connection === undefined) return undefined;
    return this.store.encryption.fingerprint(connection ? `models ${connection} ${vmId}` : `models ${vmId}`);
  }

  /** Whether a VM has anything to reach through its tunnel. */
  private needed(vmId: string) {
    return this.allowed(this.store.vm(vmId)?.own) && (this.servers.names().length > 0 || this.models.info() !== null);
  }

  /** Opens or closes the tunnels of awake VMs as the first MCP server or the hub is added, and as the last of them goes. */
  sync() {
    for (const [vmId, tunnel] of [...this.open]) {
      if (!this.needed(vmId)) {
        this.stop(vmId);
        continue;
      }
      const hash = this.modelAuthorizationHash(vmId);
      if (hash !== tunnel.models.authorizationHash) {
        tunnel.models.authorizationHash = hash;
        tunnel.models.onChange?.();
      }
    }
    for (const vmId of this.fleet.connected()) this.reconnect(vmId);
  }

  private modelAuthorizationHash(vmId: string) {
    const token = this.modelToken(vmId);
    return token ? hashToken(`Bearer ${token}`) : null;
  }

  private reconnect(vmId: string, tries = 0) {
    const backend = this.fleet.backend(vmId);
    const box = this.fleet.box(vmId);
    if (backend && box) void this.connect(vmId, backend, box, tries);
  }

  /** The VM can start while we retry. Its agents need the tunnel to reach the model hub and shared MCP servers. */
  async connect(vmId: string, backend: Backend, box: Box, tries = 0): Promise<void> {
    if (this.closed || !this.needed(vmId) || this.open.get(vmId)?.backend === backend) return;
    this.stop(vmId);
    const lifetime = new AbortController();
    const budget = this.modelBytes.get(vmId) ?? new OpenBytes();
    this.modelBytes.set(vmId, budget);
    const models: ModelRoute = {
      authorizationHash: this.modelAuthorizationHash(vmId),
      budgetFor: (pathname) => isModelPath(pathname) ? budget : undefined,
    };
    const tunnel: Tunnel = { backend, lifetime, models };
    this.open.set(vmId, tunnel);
    lifetime.signal.addEventListener("abort", () => {
      if (this.open.get(vmId) !== tunnel) return;
      this.open.delete(vmId);
      this.proxy.end({ vmId });
      // The connection can drop on its own while the VM stays awake.
      const next = tunnel.openedAt !== undefined && Date.now() - tunnel.openedAt > 60_000 ? 0 : tries + 1;
      const timer = setTimeout(() => this.reconnect(vmId, next), Math.min(1_000 * 2 ** next, 300_000));
      timer.unref?.();
      this.timers.set(vmId, timer);
    }, { once: true });
    const opening = this.listen(vmId, backend, box, lifetime, models).then(
      () => void (tunnel.openedAt = Date.now()),
      () => lifetime.abort(),
    );
    await Promise.race([opening, new Promise((resolve) => setTimeout(resolve, openMs))]);
  }

  private async listen(vmId: string, backend: Backend, box: Box, lifetime: AbortController, models: ModelRoute) {
    const vm = this.store.vm(vmId);
    const reverse = vm && this.fleet.driver(vm.provider).reverse;
    const host = vm?.sandboxId && reverse ? { sandboxId: vm.sandboxId, reverse } : { box, backend };
    await openLoopback(host, tunnelPort(vmId), (request) => this.receive(vmId, request), lifetime, models);
  }

  private async receive(vmId: string, request: Request) {
    if (request.headers.has("origin")) return new Response(null, { status: 403 });
    const { pathname } = new URL(request.url);
    const models = isModelPath(pathname);
    const token = models ? this.modelToken(vmId) : this.mcpToken(vmId);
    if (token === undefined) return modelDisconnected(410);
    const sent = request.headers.get("authorization") ?? "";
    // Hashed, so comparing tells nothing about how much of it was right.
    if (hashToken(sent) !== hashToken(`Bearer ${token}`)) return models ? modelDisconnected(403) : new Response(null, { status: 403 });
    if (models) return this.models.handle(request);
    const name = /^\/mcp\/([A-Za-z0-9_-]+)$/.exec(pathname)?.[1];
    if (!name) return new Response(null, { status: 404 });
    return this.proxy.handle(vmId, name, request);
  }

  private stop(vmId: string) {
    clearTimeout(this.timers.get(vmId));
    this.timers.delete(vmId);
    const tunnel = this.open.get(vmId);
    this.open.delete(vmId);
    tunnel?.lifetime.abort();
    this.proxy.end({ vmId });
  }

  /** Done once the programs ended, which takes a few seconds for one that has to be made to. */
  close(): Promise<void> {
    this.closed = true;
    for (const vmId of [...this.open.keys(), ...this.timers.keys()]) this.stop(vmId);
    return this.proxy.close();
  }
}
