import { EventEmitter } from "node:events";
import { request } from "node:http";
import { connect, createServer, type Socket } from "node:net";
import { expect, spyOn, test } from "bun:test";
import { providerIds } from "@vmbridge/contracts";
import { hashToken } from "../src/auth/tokens.ts";
import { PrivatePeers } from "../src/bun/peer-routes.ts";
import { openDatabase } from "../src/bun/sqlite.ts";
import { openSocket } from "../src/bun/socket.ts";
import type { Fleet } from "../src/fleet.ts";
import { mcpUpstream } from "../src/gateway/mcp-upstream.ts";
import { destination } from "../src/gateway/peer-target.ts";
import { Hub } from "../src/gateway/hub.ts";
import { McpProxy } from "../src/mcp/proxy.ts";
import { McpServers } from "../src/mcp/servers.ts";
import { ModelHub } from "../src/models/hub.ts";
import { providers } from "../src/providers/index.ts";
import type { Box } from "../src/providers/types.ts";
import { Secrets, Settings } from "../src/settings.ts";
import { Store } from "../src/store.ts";
import type { Traffic } from "../src/traffic.ts";
import { Backend } from "../src/vm/backend.ts";
import { descriptor, maxOpenRequests, peerProgram, targetOrigin } from "../src/vm/peer-agent.ts";
import { VmTunnels } from "../src/vm-tunnels.ts";
import { testEncryption } from "./key.ts";

// Run the real helper on loopback. Daytona supplies stdin through a temporary file.
function sandbox(provider: string, origin: string) {
  const local = (script: string) => script.replaceAll(targetOrigin, origin).replace("setsid nohup", Bun.which("setsid") ? "setsid nohup" : "nohup");
  return {
    provider,
    files: { write: (path: string, text: string) => Bun.write(path, local(text), { mode: 0o600 }) },
    async run(command: string, options: { stdin?: string }) {
      const child = Bun.spawn(["bash", "-c", command], { stdin: Buffer.from(local(options.stdin ?? "")), stdout: "pipe", stderr: "pipe" });
      const [exitCode, stdout, stderr] = await Promise.all([child.exited, new Response(child.stdout).text(), new Response(child.stderr).text()]);
      return { ok: exitCode === 0, stdout, stderr, exitCode };
    },
  } as unknown as Box;
}

// T3's tunnel connects to a loopback port before upgrading, then copies raw TCP bytes.
function preview() {
  const calls: { path: string; authorization: string | null; cookie: string | null; daytona: string | null }[] = [];
  /** Each tunnel's end at the VM, to hold back what the VM sends as a slow connection does. */
  const pumps = new Set<Socket>();
  const server = Bun.serve<Socket>({
    hostname: "127.0.0.1", port: 0,
    async fetch(request, server) {
      const url = new URL(request.url);
      const authorization = request.headers.get("authorization");
      const cookie = request.headers.get("cookie");
      const daytona = request.headers.get("x-daytona-preview-token");
      calls.push({ path: url.pathname, authorization, cookie, daytona });
      if (url.searchParams.get("preview") !== "provider-query") return new Response(null, { status: 403 });
      if (url.pathname === "/api/auth/websocket-ticket/media") return Response.json({ ticket: "media-only" });
      if (url.pathname !== "/api/preview/tunnel" || url.searchParams.get("wsTicket") !== "media-only") return new Response(null, { status: 403 });
      const tcp = connect(Number(url.searchParams.get("port")), "127.0.0.1");
      await new Promise<void>((resolve, reject) => tcp.once("connect", resolve).once("error", reject));
      pumps.add(tcp);
      if (!server.upgrade(request, { data: tcp })) tcp.destroy();
    },
    websocket: {
      backpressureLimit: 1024 * 1024,
      open(socket) {
        // Match T3's tunnel pump. Continuing past backpressure drops frames on large bundles.
        socket.data.on("data", (bytes) => {
          if (socket.send(bytes) === -1) socket.data.pause();
        });
        socket.data.on("close", () => socket.close());
      },
      drain(socket) { socket.data.resume(); },
      message(socket, bytes) { socket.data.write(bytes); },
      close(socket) { socket.data.destroy(); },
    },
  });
  const url = server.url.origin + "/?preview=provider-query";
  const source = new Backend("daytona", { url, headers: { "X-Daytona-Preview-Token": "daytona-secret" } }, "src-admin", openSocket, "daytona");
  const target = new Backend("superserve", { url, headers: { Authorization: "Bearer provider", Cookie: "proxy=cookie" } }, "dst-admin", openSocket, "superserve");
  return { calls, pumps, server, source, target };
}

function setup(origin: string, localPort?: number) {
  const db = openDatabase(":memory:");
  const store = new Store(db, testEncryption);
  const settings = new Settings(db);
  for (const id of providerIds) {
    store.insertVm({ id, name: id, provider: id, size: providers[id].defaultSize, state: "ready", createdAt: 0 });
    store.updateVm(id, { sandboxId: id });
    store.saveSnapshot(id, "config", { environment: { environmentId: id } });
  }
  const { calls, pumps, server, source, target } = preview();
  const fleet = Object.assign(new EventEmitter(), {
    driver: () => ({}),
    box: (id: string) => sandbox(id, origin),
    backend: (id: string) => id === "daytona" ? source : target,
    ensure: async (id: string) => id === "daytona" ? source : target,
  }) as unknown as Fleet;
  const hub = new Hub(store, settings, fleet, { record() {} } as unknown as Traffic, { get: () => null, lastDisk: () => null });
  const routes = new PrivatePeers(hub, async () => localPort);
  return {
    hub, routes, calls, pumps, settings,
    [Symbol.dispose]() { routes.close(); hub.close(); db.close(); void server.stop(true); },
  };
}

async function reachable(url: string, expected: boolean) {
  for (let i = 0; i < 100; i++) {
    const answered = await fetch(url, { signal: AbortSignal.timeout(500) }).then(() => true, () => false);
    if (answered === expected) return;
    await Bun.sleep(20);
  }
  throw new Error("The private port did not change state.");
}

test("Daytona to an Authorization preview keeps provider, administrator and link credentials separate", async () => {
  let environmentId = "superserve";
  const requests: { url: string; headers: Record<string, string>; body: string }[] = [];
  const finish = Promise.withResolvers<void>();
  using target = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const url = new URL(request.url);
      if (url.pathname === descriptor) return Response.json({ environmentId });
      requests.push({ url: url.pathname + url.search, headers: Object.fromEntries(request.headers), body: await request.text() });
      if (url.pathname === "/oauth/mcp/decision") return Response.json({ redirectTo: "http://localhost/?code=exchange" });
      if (url.pathname === "/oauth/mcp/token") return Response.json({ access_token: "peer-secret" });
      if (url.pathname.endsWith("/stream")) return new Response(new ReadableStream({
        async start(controller) {
          controller.enqueue(Buffer.from("first"));
          await finish.promise;
          controller.enqueue(Buffer.from("second"));
          controller.close();
        },
      }));
      return Response.json({ ok: true }, { headers: { "Set-Cookie": "private", "mcp-session-id": "session" } });
    },
  });
  using t = setup(target.url.origin);
  for (const id of providerIds) expect(t.routes.supported(id)).toBeTrue();
  const access = "approval-required";
  const { url, ticket } = await t.routes.prepare("daytona", "superserve", environmentId, "real-code", access);
  // From 32768 up, a connection in the VM may already use the port, and the link then cannot open.
  expect(Number(new URL(url).port)).toBeLessThan(32_768);
  const post = (path: string, body: string, headers = {}) => fetch(url + path, { method: "POST", body, headers });
  expect((await post("/api/auth/pairing-token", "")).status).toBe(403);
  expect((await post("/mcp", "")).status).toBe(403);
  expect((await post("/mcp", "", { authorization: "Bearer unpaired" })).status).toBe(403);
  expect((await post("/oauth/mcp/register", "", { origin: "https://untrusted.test" })).status).toBe(403);
  const decision = JSON.stringify({ authorization: {}, decision: { code: ticket, access, _tag: "pairing-code" } });
  expect((await post("/oauth/mcp/decision", decision)).status).toBe(200);
  expect((await post("/oauth/mcp/decision", decision)).status).toBe(403);
  expect(JSON.parse(requests[0]!.body)).toMatchObject({ decision: { code: "real-code" }, authorization: { resource: targetOrigin + "/mcp" } });
  expect((await post("/oauth/mcp/token", "code=other")).status).toBe(403);
  expect(await (await post("/oauth/mcp/token", "code=exchange")).json()).toEqual({ access_token: "peer-secret" });
  expect((await post("/oauth/mcp/token", "code=exchange")).status).toBe(403);
  expect((await post("/oauth/mcp/revoke", "token=wrong")).status).toBe(403);
  expect((await post("/mcp", "", { authorization: "Bearer wrong" })).status).toBe(403);
  const headers = { authorization: "Bearer peer-secret", "t3-mode-limit": access, cookie: "source-cookie" };
  const response = await post("/mcp?ignored", "x".repeat(180000), headers);
  expect(response.headers.has("set-cookie")).toBeFalse();
  expect(response.headers.get("mcp-session-id")).toBe("session");
  expect(requests.at(-1)).toMatchObject({ url: "/mcp", headers: { authorization: "Bearer peer-secret", "t3-mode-limit": access } });
  expect(requests.at(-1)!.body.length).toBe(180000);
  expect(JSON.stringify(requests)).not.toMatch(/provider|admin|source-cookie|daytona-secret/);
  expect(JSON.stringify(t.settings.get("peerRoutes"))).not.toMatch(/secret|real-code|exchange|admin/);
  expect(t.calls).toContainEqual({ path: "/api/auth/websocket-ticket/media", authorization: "Bearer src-admin", cookie: null, daytona: "daytona-secret" });
  expect(t.calls).toContainEqual({ path: "/api/auth/websocket-ticket/media", authorization: "Bearer provider",
    cookie: "proxy=cookie; t3_session_" + hashToken("superserve").slice(0, 12) + "=dst-admin", daytona: null });
  expect(t.calls.filter((call) => call.path === "/api/preview/tunnel").every((call) => !JSON.stringify(call).includes("admin"))).toBeTrue();
  const upload = "/api/attachments/upload/claims." + "a".repeat(43);
  const bundle = { ...headers, "content-type": "application/x-git-bundle" };
  expect((await post(upload + "?extra", "bundle", bundle)).status).toBe(403);
  expect((await post(upload, "bundle", bundle)).ok).toBeTrue();
  expect(requests.at(-1)).toMatchObject({ url: upload, body: "bundle" });
  expect(requests.at(-1)!.headers.authorization).toBeUndefined();
  const stream = await fetch(url + "/api/links/thread/stream?threadId=t", { headers });
  const reader = stream.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toBe("first");
  expect(requests.at(-1)?.url).toBe("/api/links/thread/stream?threadId=t");
  expect((await post("/mcp", "concurrent", headers)).ok).toBeTrue();
  finish.resolve();
  expect(new TextDecoder().decode((await reader.read()).value)).toBe("second");
  t.hub.emit("offline", "superserve");
  const backend = t.hub.fleet.backend;
  t.hub.fleet.backend = (id) => id === "superserve" ? undefined : backend(id);
  expect((await fetch(url + descriptor)).status).toBe(200);
  expect((await post("/mcp", "wake", headers)).status).toBe(200);
  t.hub.fleet.backend = backend;
  expect(t.calls.filter((call) => call.path === "/api/preview/tunnel")).toHaveLength(3);
  environmentId = "wrong";
  expect((await post("/mcp", "must not arrive", headers)).status).toBe(403);
  expect(requests.at(-1)?.body).toBe("wake");
  t.hub.emit("offline", "daytona");
  await reachable(url, false);
  t.hub.emit("awake", "daytona");
  await reachable(url, true);
  t.routes.remove("daytona", "superserve");
  await reachable(url, false);
  expect(t.settings.get("peerRoutes")).toEqual([]);
}, 15000);

test("an Authorization source can reach Daytona, and shutdown closes its listener and streams", async () => {
  const cancelled = Promise.withResolvers<void>();
  using target = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch(request) {
      if (new URL(request.url).pathname === descriptor) return Response.json({ environmentId: "daytona" });
      request.signal.addEventListener("abort", () => cancelled.resolve());
      return new Response(new ReadableStream({ start(controller) { controller.enqueue(Buffer.from("line")); } }));
    },
  });
  using t = setup(target.url.origin);
  const { url } = await t.routes.prepare("superserve", "daytona", "daytona", "code", "approval-required");
  expect((await (await fetch(url + descriptor)).json())).toEqual({ environmentId: "daytona" });
  t.settings.set("peerRoutes", t.settings.get("peerRoutes").map((route) => ({ ...route, bearerHash: hashToken("Bearer peer") })));
  const stream = await fetch(url + "/api/links/thread/stream", { headers: { authorization: "Bearer peer" } });
  const reader = stream.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toBe("line");
  t.routes.close();
  await cancelled.promise;
  await reachable(url, false);
}, 15000);

test("a failed private channel drops the provisional route and hides provider errors", async () => {
  using t = setup("http://127.0.0.1:1");
  t.hub.fleet.box = () => ({ run: async () => { throw new Error("private provider token"); } }) as unknown as Box;
  await expect(t.routes.prepare("superserve", "daytona", "daytona", "code", "approval-required")).rejects.toThrow("Could not open the private peer port.");
  expect(t.settings.get("peerRoutes")).toEqual([]);
});

test("inbound calls through an Authorization preview send only the native peer bearer", async () => {
  const caps = { mcpModeLimitHeader: true, linkFence: true, peerLinkPairingCodes: true, linkThreadStream: true };
  const environmentId = "superserve";
  using server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch(request) {
      if (new URL(request.url).pathname === descriptor) return Response.json({ environmentId, capabilities: caps });
      return Response.json([request.headers.get("authorization"), request.headers.get("cookie")]);
    },
  });
  using t = setup(server.url.origin);
  const target = { vmId: environmentId, environmentId, sealed: "" };
  for (let i = 0; i < 2; i++) {
    const { send, resource } = await destination(t.hub, target, AbortSignal.timeout(5000));
    expect(resource).toBe(targetOrigin + "/mcp");
    const result = await send("/mcp", "{}", new Headers({ authorization: "Bearer scoped-peer" }));
    expect(await result.json()).toEqual(["Bearer scoped-peer", null]);
  }
  expect(t.calls.filter((call) => call.path === "/api/preview/tunnel")).toHaveLength(1);
});

test("signed bundles cross both helpers in one POST up to 50 MiB, other requests stop at 16 MiB", async () => {
  const MiB = 1024 * 1024;
  const upload = "/api/attachments/upload/claims." + "a".repeat(43);
  const bundle = new Headers({ "content-type": "application/x-git-bundle", authorization: "Bearer peer", cookie: "source" });
  let environmentId = "superserve";
  const capabilities = { mcpModeLimitHeader: true, linkFence: true, peerLinkPairingCodes: true, linkThreadStream: true };
  const received: { path: string; headers: Headers; hash: string }[] = [];
  const attempts: string[] = [];
  using server = Bun.serve({
    hostname: "127.0.0.1", port: 0, maxRequestBodySize: 60 * MiB,
    async fetch(request) {
      const path = new URL(request.url).pathname;
      if (path === descriptor) return Response.json({ environmentId, capabilities });
      attempts.push(path);
      if (received.some((item) => item.path === path)) return new Response(null, { status: 404 });
      const hash = new Bun.CryptoHasher("sha256");
      for await (const chunk of request.body!) hash.update(chunk);
      received.push({ path, headers: request.headers, hash: hash.digest("hex") });
      return new Response(null, { status: 204 });
    },
  });
  using t = setup(server.url.origin);
  const { url } = await t.routes.prepare("daytona", "superserve", environmentId, "code", "approval-required");
  const post = (path: string, body: Uint8Array | ReadableStream<Uint8Array>) => fetch(url + path, { method: "POST", body, headers: bundle });
  expect((await post(upload, new Uint8Array(1))).status).toBe(403);
  t.settings.set("peerRoutes", t.settings.get("peerRoutes").map((route) => ({ ...route, bearerHash: hashToken("Bearer peer") })));
  const bytes = Buffer.alloc(50 * MiB + 1);
  for (let i = 0; i + 4 <= bytes.length; i += 4096) bytes.writeUInt32LE(i, i);
  const full = bytes.subarray(0, 50 * MiB);
  expect((await post(upload, full)).status).toBe(204);
  expect(attempts).toEqual([upload]);
  expect(received[0]!.hash).toBe(new Bun.CryptoHasher("sha256").update(full).digest("hex"));
  expect(received[0]!.headers.get("content-type")).toBe("application/x-git-bundle");
  expect(received[0]!.headers.has("authorization")).toBeFalse();
  expect(received[0]!.headers.has("cookie")).toBeFalse();
  expect((await post(upload, full.subarray(0, 2 * MiB))).status).toBe(404);
  expect((await post(upload, bytes)).status).toBe(413);
  const chunked = new ReadableStream<Uint8Array>({
    start(controller) {
      for (let i = 0; i < bytes.length; i += MiB) controller.enqueue(bytes.subarray(i, i + MiB));
      controller.close();
    },
  });
  expect((await post(upload, chunked)).status).toBe(413);
  expect((await post("/mcp", bytes.subarray(0, 16 * MiB + 1))).status).toBe(413);
  expect(attempts).toEqual([upload, upload]);
  expect((await post("/mcp", bytes.subarray(0, 16 * MiB))).status).toBe(204);
  const inbound = upload.replace("claims", "inbound");
  const { send } = await destination(t.hub, { vmId: environmentId, environmentId, sealed: "" }, AbortSignal.timeout(15000));
  const data = bytes.buffer.slice(0, 17 * MiB);
  expect(() => send(inbound, bytes.buffer, bundle)).toThrow();
  expect(() => send(inbound + "?extra", data, bundle)).toThrow();
  expect(() => send(inbound, data, new Headers({ "content-type": "text/plain" }))).toThrow();
  expect(() => send("/mcp", data, bundle)).toThrow();
  expect((await send(inbound, data, bundle)).status).toBe(204);
  expect(received.at(-1)!.hash).toBe(new Bun.CryptoHasher("sha256").update(data).digest("hex"));
  expect(received.at(-1)!.headers.has("authorization")).toBeFalse();
  environmentId = "replaced";
  expect((await send(upload.replace("claims", "wrong"), data, bundle)).status).toBe(403);
  expect(attempts).toEqual([upload, upload, "/mcp", inbound]);
}, 30000);

test("cancelling a bundle aborts its native POST without disconnecting other peer traffic", async () => {
  const started = Promise.withResolvers<void>();
  const cancelled = Promise.withResolvers<void>();
  using server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      if (new URL(request.url).pathname === descriptor) return Response.json({ environmentId: "superserve" });
      request.signal.addEventListener("abort", () => cancelled.resolve());
      await request.body!.getReader().read();
      started.resolve();
      await cancelled.promise;
      return new Response(null, { status: 204 });
    },
  });
  using t = setup(server.url.origin);
  const { url } = await t.routes.prepare("daytona", "superserve", "superserve", "code", "approval-required");
  t.settings.set("peerRoutes", t.settings.get("peerRoutes").map((route) => ({ ...route, bearerHash: hashToken("Bearer peer") })));
  const controller = new AbortController();
  const pending = fetch(url + "/api/attachments/upload/claims." + "a".repeat(43), {
    method: "POST", body: new Uint8Array(17 * 1024 * 1024), headers: { "content-type": "application/x-git-bundle" }, signal: controller.signal,
  });
  await started.promise;
  controller.abort();
  await expect(pending).rejects.toThrow();
  await cancelled.promise;
  expect((await fetch(url + descriptor)).status).toBe(200);
  expect(t.calls.filter((call) => call.path === "/api/preview/tunnel")).toHaveLength(2);
}, 15000);

test("provider sessions cross an Authorization preview only inside the verified loopback channel", async () => {
  let environmentId = "superserve";
  const requests: { method: string; url: string; headers: Record<string, string>; body: string }[] = [];
  const cancelled = Promise.withResolvers<void>();
  using server = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      const { pathname, search } = new URL(request.url);
      if (pathname === descriptor) return Response.json({ environmentId });
      requests.push({ method: request.method, url: pathname + search, headers: Object.fromEntries(request.headers), body: await request.text() });
      if (request.headers.get("mcp-session-id") === "stream") {
        request.signal.addEventListener("abort", () => cancelled.resolve());
        return new Response(new ReadableStream({ start(controller) { controller.enqueue(Buffer.from("first")); } }));
      }
      return new Response("data: hello\n\n", {
        headers: { "content-type": "text/event-stream", "mcp-session-id": "session", "mcp-extra": "ok", "set-cookie": "private" },
      });
    },
  });
  using t = setup(server.url.origin);
  const settings = { mcpGatewayEnabled: true, mcpServers: { docs: { enabled: true, transport: { type: "http", url: "https://docs.example" } } } };
  t.hub.nativeConfig("superserve")!.settings = settings;
  t.hub.nativeConfig("daytona")!.settings = settings;
  const authorization = "Bearer " + "a".repeat(43);
  const request = (method: string) => new Request("http://bridge/mcp/up/docs--superserve?ignored", {
    method, headers: { authorization, "last-event-id": "42", "mcp-protocol-version": "2025-11-25", "mcp-extra": "keep", cookie: "customer", "t3-mode-limit": "auto" },
    body: method === "POST" ? "body" : undefined,
  });
  expect((await mcpUpstream(t.hub, request("POST"), "docs")).status).toBe(401);
  for (const method of ["POST", "GET", "DELETE"]) {
    const result = await mcpUpstream(t.hub, request(method), "docs--superserve");
    expect(await result.text()).toBe("data: hello\n\n");
    expect(result.headers.get("mcp-session-id")).toBe("session");
    expect(result.headers.get("mcp-extra")).toBe("ok");
    expect(result.headers.has("set-cookie")).toBeFalse();
    expect(requests.at(-1)).toMatchObject({
      method, url: "/mcp/up/docs", body: method === "POST" ? "body" : "",
      headers: { authorization, "last-event-id": "42", "mcp-protocol-version": "2025-11-25", "mcp-extra": "keep" },
    });
  }
  expect(JSON.stringify(requests)).not.toMatch(/admin|provider|customer|t3-mode-limit|cookie/);
  expect(JSON.stringify(t.calls)).not.toContain(authorization);
  expect(t.calls.filter((call) => call.path === "/api/preview/tunnel")).toHaveLength(1);
  const stream = request("GET");
  stream.headers.set("mcp-session-id", "stream");
  const response = await mcpUpstream(t.hub, stream, "docs--superserve");
  const reader = response.body!.getReader();
  expect(new TextDecoder().decode((await reader.read()).value)).toBe("first");
  await reader.cancel();
  await cancelled.promise;
  environmentId = "replacement";
  expect((await mcpUpstream(t.hub, request("POST"), "docs--superserve")).status).toBe(403);
  expect(requests).toHaveLength(4);
});

test("an agent on a VM reaches MCP servers through VM Bridge, and only with its VM's token", async () => {
  const sessions: (string | null)[] = [];
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      sessions.push(request.headers.get("mcp-session-id"));
      expect(request.headers.get("authorization")).toBe("Bearer service-key");
      if (request.method === "DELETE") return new Response(null, { status: 200 });
      const { id, method, params } = (await request.json()) as { id: number; method: string; params: { protocolVersion?: string } };
      const result = method === "initialize" ? { protocolVersion: params.protocolVersion, capabilities: {}, serverInfo: { name: "s", version: "1" } } : { echoed: request.headers.get("mcp-method") };
      return Response.json({ jsonrpc: "2.0", id, result }, { headers: { "mcp-session-id": "upstream", "set-cookie": "private" } });
    },
  });
  using t = setup("http://127.0.0.1:1");
  const { fleet } = t.hub;
  const connected = ["daytona"];
  Object.assign(fleet, { connected: () => connected });
  const secrets = new Secrets(t.hub.store.db, testEncryption);
  const servers = new McpServers(secrets);
  const tunnels = new VmTunnels(fleet, servers, new McpProxy(servers), new ModelHub(secrets), t.hub.store);
  servers.onChange = () => tunnels.sync();
  try {
    servers.add("work", { type: "http", url: upstream.url.href, headers: { Authorization: "Bearer service-key" } });
    const { url, token } = tunnels.entries("daytona")[0]!;
    expect(tunnels.entries("superserve")[0]!.token).not.toBe(token);
    // Repositories the user does not trust get none of it.
    const own = { repo: "a/b" };
    const row = { provider: "e2b" as const, size: "4x8", state: "ready" as const, createdAt: 0 };
    t.hub.store.insertVm({ ...row, id: "separate", name: "separate", own: { ...own, separate: { github: true, agent: null } } });
    t.hub.store.insertVm({ ...row, id: "limited", name: "limited", own: { ...own, internet: { hosts: [], added: [] } } });
    expect([tunnels.entries("separate"), tunnels.entries("limited")]).toEqual([[], []]);
    await reachable(url, true);
    const post = (method: string, headers: Record<string, string> = {}) =>
      fetch(url, { method: "POST", headers: { authorization: `Bearer ${token}`, "content-type": "application/json", ...headers }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params: { protocolVersion: "2025-11-25" } }) });

    const hello = await post("initialize");
    expect(hello.headers.get("mcp-session-id")).toBe("upstream");
    expect(hello.headers.get("set-cookie")).toBeNull();
    // Newer versions of the protocol have headers of their own.
    expect(await (await post("tools/list", { "mcp-session-id": "upstream", "mcp-method": "tools/list" })).json()).toMatchObject({ result: { echoed: "tools/list" } });
    expect(sessions.at(-1)).toBe("upstream");
    expect((await fetch(url, { headers: { authorization: `Bearer ${token}` } })).status).toBe(405);
    expect((await fetch(url, { method: "DELETE", headers: { authorization: `Bearer ${token}`, "mcp-session-id": "upstream" } })).status).toBe(200);

    const before = sessions.length;
    expect((await post("tools/list", { authorization: `Bearer ${tunnels.entries("superserve")[0]!.token}` })).status).toBe(403);
    expect((await post("tools/list", { origin: "https://page.example" })).status).toBe(403);
    expect(sessions.length).toBe(before);

    // The last server gone closes the way in, and a new one opens it again.
    servers.remove("work");
    await reachable(url, false);
    servers.add("work", { type: "http", url: upstream.url.href, headers: { Authorization: "Bearer service-key" } });
    await reachable(url, true);
    connected.length = 0;
    fleet.emit("offline", "daytona");
    await reachable(url, false);
  } finally {
    tunnels.close();
  }
});

/** A provider's own SSH forwarding a VM's port. */
const reverse = async (_sandboxId: string, port: number, local: number) => {
  const forward = createServer((socket) => {
    const inner = connect(local, "127.0.0.1");
    socket.pipe(inner).pipe(socket);
    socket.on("error", () => inner.destroy()).on("close", () => inner.destroy());
    inner.on("error", () => socket.destroy()).on("close", () => socket.destroy());
  }).listen(port, "127.0.0.1");
  return () => void forward.close();
};

test("the model tunnel becomes ready only when the VM port opens on the current backend", async () => {
  using upstream = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ data: [] }) });
  using t = setup("http://127.0.0.1:1");
  const { fleet, store } = t.hub;
  const secrets = new Secrets(store.db, testEncryption);
  const servers = new McpServers(secrets);
  const models = new ModelHub(secrets);
  const tunnels = new VmTunnels(fleet, servers, new McpProxy(servers), models, store);
  const id = "daytona";
  const backend = fleet.backend(id)!;
  const box = fleet.box(id)!;
  let port = Promise.withResolvers<() => void>();
  Object.assign(fleet, { driver: () => ({ reverse: () => port.promise }) });
  try {
    await models.connect(upstream.url.origin, "test");
    const failed = tunnels.connect(id, backend, box);
    port.reject(new Error("Cannot forward the port."));
    await failed;
    expect(tunnels.modelsReady(id)).toBeFalse();
    port = Promise.withResolvers();
    const retry = tunnels.connect(id, backend, box);
    expect(tunnels.modelsReady(id)).toBeFalse();
    port.resolve(() => {});
    await retry;
    expect(tunnels.modelsReady(id)).toBeTrue();
    Object.assign(fleet, { backend: () => undefined });
    expect(tunnels.modelsReady(id)).toBeFalse();
  } finally {
    await tunnels.close();
  }
});

/** The daytona VM with an MCP server, which keeps its tunnel open, and `address` as its model hub. */
async function modelVm(transport: string, address: string) {
  const t = setup("http://127.0.0.1:1");
  const { fleet, store } = t.hub;
  Object.assign(fleet, { connected: () => ["daytona"], driver: () => (transport === "SSH" ? { reverse } : {}) });
  const secrets = new Secrets(store.db, testEncryption);
  const servers = new McpServers(secrets);
  const models = new ModelHub(secrets);
  const tunnels = new VmTunnels(fleet, servers, new McpProxy(servers), models, store);
  models.onChange = servers.onChange = () => tunnels.sync();
  servers.add("work", { type: "http", url: `${address}/mcp`, headers: {} });
  await models.connect(address, "hub-key");
  /** The VM's own key for the hub, as its agents have it once they started again. */
  const token = () => tunnels.modelSecrets(store.vm("daytona")!)!.anthropicAuthToken!;
  const base = tunnels.modelSecrets(store.vm("daytona")!)!.anthropicBaseUrl;
  await reachable(base!, true);
  const mcp = tunnels.entries("daytona")[0]!;
  return {
    t, models, base: base!, mcpToken: mcp.token,
    get token() { return token(); },
    post: (path: string, init: RequestInit = {}) => {
      const headers = new Headers(init.headers);
      if (!headers.has("authorization")) headers.set("authorization", `Bearer ${token()}`);
      return fetch(base + path, { method: "POST", body: "{}", ...init, headers });
    },
    askMcp: (params?: object) => fetch(mcp.url, { method: "POST", headers: { authorization: `Bearer ${mcp.token}` }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params }) }),
    async [Symbol.asyncDispose]() {
      await tunnels.close();
      await reachable(base!, false);
      t[Symbol.dispose]();
    },
  };
}

// The port on the VM is the real helper's over T3, and VM Bridge's own server where the provider forwards one over SSH.
test.each(["T3", "SSH"])("Claude and Codex on a VM reach the model hub over %s, and only with that VM's token", async (transport) => {
  const asked: { url: string; headers: Headers; body: string }[] = [];
  const more = Promise.withResolvers<void>();
  const cancelled = Promise.withResolvers<void>();
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      const url = new URL(request.url);
      asked.push({ url: url.pathname + url.search, headers: request.headers, body: await request.text() });
      if (url.pathname === "/v1/models") return Response.json({ data: [] });
      if (url.pathname === "/v1/responses") request.signal.addEventListener("abort", () => cancelled.resolve());
      return new Response(new ReadableStream({
        async start(controller) {
          controller.enqueue(Buffer.from("data: first\n\n"));
          if (url.pathname === "/v1/responses") return;
          await more.promise;
          controller.enqueue(Buffer.from("data: second\n\n"));
          controller.close();
        },
      }), { headers: { "content-type": "text/event-stream", "request-id": "r1" } });
    },
  });
  using t = setup("http://127.0.0.1:1");
  const { fleet, store } = t.hub;
  Object.assign(fleet, { connected: () => ["daytona"], driver: () => (transport === "SSH" ? { reverse } : {}) });
  const secrets = new Secrets(store.db, testEncryption);
  const servers = new McpServers(secrets);
  const models = new ModelHub(secrets);
  const tunnels = new VmTunnels(fleet, servers, new McpProxy(servers), models, store);
  models.onChange = servers.onChange = () => tunnels.sync();
  const vm = (id: string) => tunnels.modelSecrets(store.vm(id)!);
  try {
    expect(vm("daytona")).toBeUndefined();
    await models.connect(upstream.url.origin, "hub-key");
    const { anthropicBaseUrl: base, anthropicAuthToken: token } = vm("daytona")!;
    await reachable(base!, true);
    const post = (path: string, headers: Record<string, string> = {}, init: RequestInit = {}) =>
      fetch(base + path, { method: "POST", headers: { authorization: `Bearer ${token}`, ...headers }, body: "{}", ...init });

    const sent = { "anthropic-version": "2023-06-01", "anthropic-beta": "one,two", "session-id": "s1", "x-stainless-lang": "js" };
    const answer = await post("/v1/messages?beta=true", sent);
    expect([answer.status, answer.headers.get("content-type"), answer.headers.get("request-id")]).toEqual([200, "text/event-stream", "r1"]);
    expect(tunnels.modelsReady("daytona")).toBeTrue();
    // The first part is here while the hub still holds the second back.
    const reader = answer.body!.getReader();
    const read = async () => new TextDecoder().decode((await reader.read()).value);
    expect(await read()).toBe("data: first\n\n");
    more.resolve();
    expect(await read()).toBe("data: second\n\n");
    expect(asked.at(-1)).toMatchObject({ url: "/v1/messages?beta=true", body: "{}" });
    expect(Object.fromEntries(asked.at(-1)!.headers)).toMatchObject({ ...sent, authorization: "Bearer hub-key" });

    const leaving = new AbortController();
    const long = await post("/v1/responses", {}, { signal: leaving.signal });
    await long.body!.getReader().read();
    leaving.abort();
    await cancelled.promise;

    const before = asked.length;
    // Codex asks for a WebSocket first, and goes on with plain requests only after this answer.
    const upgrade = await new Promise<string>((resolve, reject) => {
      const { port, pathname } = new URL(base!);
      const nonce = crypto.getRandomValues(Buffer.alloc(16)).toString("base64");
      const socket = connect(Number(port), "127.0.0.1", () => socket.write(`GET ${pathname}/v1/responses HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${token}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: ${nonce}\r\n\r\n`));
      socket.once("data", (data) => (resolve(String(data)), socket.destroy())).once("error", reject);
    });
    expect(upgrade).toStartWith("HTTP/1.1 426 ");
    const large = await post("/v1/messages", {}, { body: new Uint8Array(16 * 1024 * 1024 + 1) });
    expect([large.status, await large.json()]).toMatchObject([413, { error: { message: expect.stringContaining("16 MB") } }]);
    servers.add("work", { type: "http", url: upstream.url.href, headers: {} });
    for (const other of [vm("superserve")!.anthropicAuthToken, tunnels.entries("daytona")[0]!.token, "hub-key"]) {
      expect((await post("/v1/messages", { authorization: `Bearer ${other}` })).status).toBe(403);
    }
    expect((await fetch(tunnels.entries("daytona")[0]!.url, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: "{}" })).status).toBe(403);
    expect(asked.slice(before).filter(({ url }) => url.startsWith("/v1/"))).toEqual([]);

    // Either of the two keeps the one port open.
    models.disconnect();
    expect(tunnels.modelsReady("daytona")).toBeFalse();
    expect(vm("daytona")).toBeUndefined();
    await reachable(base!, true);
    servers.remove("work");
    await reachable(base!, false);
  } finally {
    await tunnels.close();
  }
}, 15_000);

test.each(["T3", "SSH"])("headers that a connection names as its own stay on it over %s", async (transport) => {
  const asked: Headers[] = [];
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch(request) {
      if (request.url.endsWith("/messages")) asked.push(request.headers);
      return Response.json({ data: [] }, { headers: { connection: "keep-alive, X-Hub-Hop", "x-hub-hop": "1", "request-id": "r1" } });
    },
  });
  await using vm = await modelVm(transport, upstream.url.origin);
  const answer = await vm.post("/v1/messages", { headers: { connection: "keep-alive, X-Local-Trace", "x-local-trace": "1", "session-id": "s1" } });
  expect([asked[0]!.get("x-local-trace"), asked[0]!.get("session-id")]).toEqual([null, "s1"]);
  expect([answer.headers.get("x-hub-hop"), answer.headers.get("request-id")]).toEqual([null, "r1"]);
});

test.each(["T3", "SSH"])("disconnecting the model hub ends its running answers over %s, and nothing else on the tunnel", async (transport) => {
  const cancelled: string[] = [];
  const asked: string[] = [];
  const mcpAnswer = Promise.withResolvers<void>();
  let answers!: ReadableStreamDefaultController<Uint8Array>;
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      const { pathname } = new URL(request.url);
      if (pathname === "/v1/models") return Response.json({ data: [] });
      const body = await request.text();
      if (pathname === "/mcp") {
        if (!body.includes("tools/list")) return new Response(null, { status: 404 });
        asked.push(pathname);
        await mcpAnswer.promise;
        return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } });
      }
      asked.push(pathname);
      request.signal.addEventListener("abort", () => cancelled.push(pathname));
      if (pathname === "/v1/responses") await new Promise(() => {});
      return new Response(new ReadableStream({ start: (controller) => void (answers = controller).enqueue(Buffer.from("first")) }));
    },
  });
  using next = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ data: [] }) });
  await using vm = await modelVm(transport, upstream.url.origin);
  const reader = (await vm.post("/v1/messages")).body!.getReader();
  const read = async () => new TextDecoder().decode((await reader.read()).value);
  expect(await read()).toBe("first");
  const waiting = vm.post("/v1/responses");
  const mcp = vm.askMcp();
  while (asked.length < 3) await Bun.sleep(5);

  // Another hub in its place is for the requests from then on.
  await vm.models.connect(next.url.origin, "hub-key");
  answers.enqueue(Buffer.from("second"));
  expect(await read()).toBe("second");
  expect(await (await vm.post("/v1/messages")).json()).toEqual({ data: [] });
  expect(cancelled).toEqual([]);

  vm.models.disconnect();
  expect(await Promise.race([reader.read().then(() => "went on", () => "ended"), Bun.sleep(2_000).then(() => "still open")])).toBe("ended");
  const refused = await waiting;
  expect([refused.status, await refused.json()]).toMatchObject([410, { error: { message: expect.stringContaining("disconnected") } }]);
  while (cancelled.length < 2) await Bun.sleep(5);
  mcpAnswer.resolve();
  expect(await (await mcp).json()).toMatchObject({ result: { tools: [] } });
}, 15_000);

test.each([["T3", "disconnected"], ["SSH", "disconnected"], ["T3", "replaced"], ["SSH", "replaced"]])("an upload on its way over %s as the model hub is %s never reaches the next one", async (transport, change) => {
  const listen = () => {
    const bodies: string[] = [];
    const server = Bun.serve({
      hostname: "127.0.0.1", port: 0,
      async fetch(request) {
        const body = await request.text();
        if (!request.url.endsWith("/mcp")) {
          if (request.method === "POST") bodies.push(body);
          return Response.json({ data: [] });
        }
        return body.includes("tools/list") ? Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } }) : new Response(null, { status: 404 });
      },
    });
    return { bodies, server };
  };
  const first = listen();
  const second = listen();
  using _first = first.server;
  using _second = second.server;
  await using vm = await modelVm(transport, first.server.url.origin);
  const old = vm.token;
  const { port, pathname } = new URL(vm.base);
  const body = JSON.stringify({ prompt: "for the first hub" });
  let received = "";
  const upload = connect(Number(port), "127.0.0.1");
  upload.setEncoding("utf8").on("data", (data: string) => void (received += data)).on("error", () => {});
  const receives = async (text: string) => {
    for (let i = 0; i < 400 && !received.includes(text); i++) await Bun.sleep(5);
    expect(received).toContain(text);
  };
  try {
    upload.write(`POST ${pathname}/v1/messages HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nAuthorization: Bearer ${old}\r\nContent-Length: ${body.length}\r\nExpect: 100-continue\r\n\r\n${body.slice(0, 10)}`);
    await receives("HTTP/1.1 100 ");

    if (change === "disconnected") {
      vm.models.disconnect();
      // The MCP server keeps the port open, where agents learn what happened.
      const refused = await vm.post("/v1/messages", { headers: { authorization: `Bearer ${old}` } });
      expect([refused.status, await refused.json()]).toMatchObject([410, { error: { message: expect.stringContaining("disconnected") } }]);
    }
    await vm.models.connect(second.server.url.origin, "hub-key");
    upload.write(body.slice(10));
    const boundToFirstHub = transport === "SSH" && change === "replaced";
    await receives(boundToFirstHub ? "HTTP/1.1 200 " : transport === "T3" ? "HTTP/1.1 403 " : "HTTP/1.1 410 ");
    const reached = boundToFirstHub ? [body] : [];
    const stale = await vm.post("/v1/messages", { headers: { authorization: `Bearer ${old}` } });
    expect([stale.status, await stale.json()]).toMatchObject([403, { error: { message: expect.stringContaining("Start the agent again") } }]);
    expect([first.bodies, second.bodies]).toEqual([reached, []]);

    expect((await vm.post("/v1/messages", { body: "new" })).status).toBe(200);
    expect([first.bodies, second.bodies]).toEqual([reached, ["new"]]);
    expect((await vm.askMcp()).status).toBe(200);
    expect(vm.t.pumps.size).toBe(transport === "T3" ? 1 : 0);
  } finally {
    upload.destroy();
  }
}, 15_000);

test("a VM's model key survives a restart and a new API key, but expires on disconnect or at another address", async () => {
  using upstream = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ data: [] }) });
  using t = setup("http://127.0.0.1:1");
  const { fleet, store } = t.hub;
  Object.assign(fleet, { connected: () => [] });
  /** VM Bridge as it starts on the saved settings. */
  const start = () => {
    const secrets = new Secrets(store.db, testEncryption);
    const servers = new McpServers(secrets);
    const models = new ModelHub(secrets);
    const tunnels = new VmTunnels(fleet, servers, new McpProxy(servers), models, store);
    // Hashed, so a failure prints no key.
    return { models, key: (id: string) => hashToken(tunnels.modelSecrets(store.vm(id)!)!.anthropicAuthToken!) };
  };
  // An existing agent can still use its key if the saved hub predates connection ids.
  new Secrets(store.db, testEncryption).set("models.hub", JSON.stringify({ url: upstream.url.origin, key: "fixture" }));
  const { models, key } = start();
  const original = hashToken(store.encryption.fingerprint("models daytona"));
  expect(key("daytona")).toBe(original);
  await models.connect(upstream.url.origin, "replacement");
  expect(key("daytona")).toBe(original);
  models.disconnect();
  await models.connect(upstream.url.origin, "hub-key");
  const before = key("daytona");
  expect(before).not.toBe(original);
  expect(key("superserve")).not.toBe(before);
  expect(start().key("daytona")).toBe(before);
  await models.connect(`${upstream.url.origin}/v1/`, "other-key");
  expect(key("daytona")).toBe(before);
  await models.connect(`${upstream.url.origin}/other`, "hub-key");
  const moved = key("daytona");
  expect(moved).not.toBe(before);
  await models.connect(upstream.url.origin, "hub-key");
  expect([before, moved]).not.toContain(key("daytona"));
  new Secrets(store.db, testEncryption).set("models.hub", JSON.stringify({ url: `${upstream.url.origin}/other`, key: "fixture" }));
  expect(key("daytona")).toBe(original);
  await models.connect(upstream.url.origin, "hub-key");
  expect(key("daytona")).not.toBe(original);
  expect(models.info()).toEqual({ url: upstream.url.origin });
});

/** A request whose path keeps its dots, which `fetch` would resolve before it sends it. */
const spelled = (port: string, path: string, token: string, body: string | Buffer) => new Promise<number | undefined>((resolve, reject) => {
  request({ host: "127.0.0.1", port, path, method: "POST", headers: { authorization: `Bearer ${token}` } }, (response) => resolve(response.resume().statusCode))
    .on("error", reject)
    .end(body);
});

test("model requests and MCP calls each have 64 independent slots over T3", async () => {
  let held = { models: 0, mcp: 0 };
  let answer = Promise.withResolvers<void>();
  let holdMcp = false;
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      const { promise } = answer;
      if (!request.url.endsWith("/mcp")) {
        held.models++;
        await promise;
        return Response.json({});
      }
      if (!(await request.text()).includes("tools/list")) return new Response(null, { status: 404 });
      held.mcp++;
      if (holdMcp) await promise;
      return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } });
    },
  });
  await using vm = await modelVm("T3", upstream.url.origin);
  const { port } = new URL(vm.base);
  const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  const status = (response: Promise<Response>) => response.then(({ status }) => status, () => "dropped");
  const soon = <T>(answer: Promise<T>) => Promise.race([answer, Bun.sleep(3_000).then(() => "no answer")]);
  const all = Array<number>(64).fill(200);

  const models = all.map(() => status(vm.post("/v1/messages")));
  while (held.models < 64) await Bun.sleep(5);
  expect(await soon(status(vm.askMcp()))).toBe(200);
  // The path counts as VM Bridge reads it, however it is spelled.
  expect(await soon(spelled(port, "/models/../mcp/work", vm.mcpToken, list))).toBe(200);
  expect(await soon(spelled(port, "/mcp/../models/v1/messages", vm.token, "{}"))).toBe(403);
  expect(await soon(status(vm.post("/v1/messages")))).toBe(403);
  answer.resolve();
  expect(await Promise.all(models)).toEqual(all);
  expect(await soon(status(vm.post("/v1/messages")))).toBe(200);

  answer = Promise.withResolvers();
  holdMcp = true;
  held = { models: 0, mcp: 0 };
  const mcp = all.map(() => status(vm.askMcp()));
  while (held.mcp < 64) await Bun.sleep(5);
  expect(await soon(status(vm.askMcp()))).toBe(403);
  const beside = status(vm.post("/v1/messages"));
  while (held.models < 1) await Bun.sleep(5);
  answer.resolve();
  expect(await Promise.all([beside, ...mcp])).toEqual([200, ...all]);
  expect(vm.t.pumps.size).toBe(1);
}, 15_000);

test("a full set of cancelled model requests returns 429 without closing the T3 tunnel", async () => {
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      return (await request.text()).includes("tools/list") ? Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } }) : new Response(null, { status: 404 });
    },
  });
  await using vm = await modelVm("T3", upstream.url.origin);
  const answer = Promise.withResolvers<void>();
  let held = 0;
  let left = 0;
  vm.models.handle = async (request) => {
    held++;
    request.signal.addEventListener("abort", () => left++);
    await answer.promise;
    return new Response();
  };
  const leaving = new AbortController();
  const all = Array.from({ length: 64 }, () => vm.post("/v1/messages", { signal: leaving.signal }).catch(() => "left"));
  while (held < 64) await Bun.sleep(5);
  leaving.abort();
  await Promise.all(all);
  while (left < 64) await Bun.sleep(5);
  const post = () => vm.post("/v1/messages").then(({ status }) => status, () => "dropped");
  expect(await post()).toBe(429);
  expect(held).toBe(64);
  expect((await vm.askMcp()).status).toBe(200);
  answer.resolve();
  expect(await post()).toBe(200);
  expect(vm.t.pumps.size).toBe(1);
}, 15_000);

test("a linked environment still shares 64 slots across all paths over T3", async () => {
  let held = 0;
  const answer = Promise.withResolvers<void>();
  using local = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      if (new URL(request.url).pathname === descriptor) return Response.json({ environmentId: "local" });
      held++;
      await answer.promise;
      return new Response();
    },
  });
  using t = setup("http://127.0.0.1:1", local.port);
  const { url } = await t.routes.prepare("daytona", "local", "local", "code", "approval-required");
  t.settings.set("peerRoutes", t.settings.get("peerRoutes").map((route) => ({ ...route, bearerHash: hashToken("Bearer peer") })));
  const post = (path: string) => fetch(url + path, { method: "POST", headers: { authorization: "Bearer peer" }, body: "{}" }).then(({ status }) => status);
  const all = Array.from({ length: 64 }, () => post("/mcp"));
  while (held < 64) await Bun.sleep(5);
  expect([await post("/mcp"), await post("/models/v1/messages")]).toEqual([403, 403]);
  answer.resolve();
  expect(await Promise.all(all)).toEqual(all.map(() => 200));
}, 15_000);

test("large requests from a VM wait for each other on a slow connection, and never end its tunnel", async () => {
  const sizes: number[] = [];
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      if (request.method === "POST") sizes.push((await request.arrayBuffer()).byteLength);
      return Response.json({ data: [] });
    },
  });
  using t = setup("http://127.0.0.1:1");
  Object.assign(t.hub.fleet, { connected: () => ["daytona"] });
  const secrets = new Secrets(t.hub.store.db, testEncryption);
  const servers = new McpServers(secrets);
  const models = new ModelHub(secrets);
  const tunnels = new VmTunnels(t.hub.fleet, servers, new McpProxy(servers), models, t.hub.store);
  models.onChange = () => tunnels.sync();
  try {
    await models.connect(upstream.url.origin, "hub-key");
    const { anthropicBaseUrl: base, anthropicAuthToken: token } = tunnels.modelSecrets(t.hub.store.vm("daytona")!)!;
    await reachable(base!, true);
    for (const pump of t.pumps) pump.pause();
    const body = new Uint8Array(12 * 1024 * 1024);
    const sent = Promise.all([1, 2, 3].map(() => fetch(base + "/v1/messages", { method: "POST", headers: { authorization: `Bearer ${token}` }, body }).then(({ status }) => status, () => "dropped")));
    await Bun.sleep(500);
    for (const pump of t.pumps) pump.resume();
    expect(await sent).toEqual([200, 200, 200]);
    expect(sizes).toEqual([body.length, body.length, body.length]);
  } finally {
    await tunnels.close();
  }
}, 15_000);

/** An upload under the size of one request that never ends. */
const unending = () => new ReadableStream<Uint8Array>({ start: (controller) => controller.enqueue(new Uint8Array(15 * 1024 * 1024)) });

test.each(["T3", "SSH"])("each VM recovers its model request budget when responses finish over %s", async (transport) => {
  let arrived = 0;
  let answer = Promise.withResolvers<void>();
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      await request.arrayBuffer();
      if (request.url.endsWith("/mcp")) return new Response(null, { status: 404 });
      arrived++;
      const { promise } = answer;
      return new Response(new ReadableStream({
        async start(controller) {
          controller.enqueue(Buffer.from("first"));
          await promise;
          controller.close();
        },
      }));
    },
  });
  await using vm = await modelVm(transport, upstream.url.origin);
  const body = new Uint8Array(15 * 1024 * 1024);
  /** Four requests that fit, each with the first part of its answer. */
  const fill = async (init: RequestInit = {}) => {
    const all = await Promise.all([1, 2, 3, 4].map(() => vm.post("/v1/messages", { body, ...init })));
    expect(all.map(({ status }) => status)).toEqual([200, 200, 200, 200]);
    return all;
  };
  const running = await fill();
  expect((await vm.post("/v1/messages", { body })).status).toBe(429);
  expect(arrived).toBe(4);
  answer.resolve();
  await Promise.all(running.map((response) => response.arrayBuffer()));

  // Those an agent leaves count no more, whether answered or still on their way.
  answer = Promise.withResolvers();
  const leaving = new AbortController();
  await fill({ signal: leaving.signal });
  leaving.abort();
  await Bun.sleep(200);
  const sending = new AbortController();
  const unsent = [1, 2, 3, 4].map(() => vm.post("/v1/messages", { body: unending(), signal: sending.signal }).catch(() => "left"));
  await Bun.sleep(300);
  sending.abort();
  await Promise.all(unsent);
  await Bun.sleep(200);
  await fill();
}, 20_000);

test.each(["T3", "SSH"])("requests that outlive their tunnel over %s still count on the next one", async (transport) => {
  using upstream = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ data: [] }) });
  await using vm = await modelVm(transport, upstream.url.origin);
  const answer = Promise.withResolvers<void>();
  let held = 0;
  vm.models.handle = async (request) => {
    await request.arrayBuffer();
    held++;
    await answer.promise;
    return new Response();
  };
  const post = () => vm.post("/v1/messages", { body: new Uint8Array(15 * 1024 * 1024) }).then(({ status }) => status, () => "dropped");
  const all = [1, 2, 3, 4].map(post);
  while (held < 4) await Bun.sleep(5);
  vm.t.hub.fleet.emit("offline", "daytona");
  expect(await Promise.all(all)).toEqual(["dropped", "dropped", "dropped", "dropped"]);
  await reachable(vm.base, false);
  vm.t.hub.fleet.emit("awake", "daytona");
  await reachable(vm.base, true);
  expect(await Promise.race([post(), Bun.sleep(2_000)])).toBe(429);
  answer.resolve();
  await Bun.sleep(50);
  expect(await post()).toBe(200);
}, 15_000);

test.each(["T3", "SSH"])("linked environments over %s are independent of the model request budget", async (transport) => {
  let arrived = 0;
  const five = Promise.withResolvers<void>();
  const answer = Promise.withResolvers<void>();
  using local = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      if (new URL(request.url).pathname === descriptor) return Response.json({ environmentId: "local" });
      await request.arrayBuffer();
      if (++arrived === 5) five.resolve();
      await answer.promise;
      return new Response();
    },
  });
  using t = setup("http://127.0.0.1:1", local.port);
  if (transport === "SSH") Object.assign(t.hub.fleet, { driver: () => ({ reverse }) });
  const { url } = await t.routes.prepare("daytona", "local", "local", "code", "approval-required");
  t.settings.set("peerRoutes", t.settings.get("peerRoutes").map((route) => ({ ...route, bearerHash: hashToken("Bearer peer") })));
  const body = new Uint8Array(15 * 1024 * 1024);
  const sent = [1, 2, 3, 4, 5].map(() => fetch(url + "/mcp", { method: "POST", headers: { authorization: "Bearer peer" }, body }).then(({ status }) => status));
  await Promise.race([five.promise, ...sent]);
  answer.resolve();
  expect(await Promise.all(sent)).toEqual([200, 200, 200, 200, 200]);
}, 15_000);

test.each(["T3", "SSH"])("over %s only normalized model paths count toward the budget, even with MCP requests in flight", async (transport) => {
  let asked = 0;
  const five = Promise.withResolvers<void>();
  const four = Promise.withResolvers<void>();
  const answer = Promise.withResolvers<void>();
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      if (!(await request.text()).includes("tools/list")) return new Response(null, { status: 404 });
      if (++asked === 5) five.resolve();
      await answer.promise;
      return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } });
    },
  });
  await using vm = await modelVm(transport, upstream.url.origin);
  let held = 0;
  vm.models.handle = async (request) => {
    await request.arrayBuffer();
    if (++held === 4) four.resolve();
    await answer.promise;
    return new Response();
  };
  const size = 15 * 1024 * 1024;
  const mcp = [1, 2, 3, 4, 5].map(() => vm.askMcp({ padding: "x".repeat(size) }).then(({ status }) => status));
  await Promise.race([five.promise, ...mcp]);
  const models = [1, 2, 3, 4].map(() => vm.post("/v1/messages", { body: new Uint8Array(size) }).then(({ status }) => status));
  await Promise.race([four.promise, ...models]);
  const refused = spelled(new URL(vm.base).port, "/mcp/../models/v1/messages", vm.token, Buffer.alloc(size));
  const fifth = await Promise.race([refused, Bun.sleep(5_000)]);
  answer.resolve();
  expect(await Promise.all(mcp)).toEqual([200, 200, 200, 200, 200]);
  expect(await Promise.all(models)).toEqual([200, 200, 200, 200]);
  expect(fifth).toBe(429);
}, 15_000);

test.each(["T3", "SSH"])("many uploads without a length count over %s while they are read", async (transport) => {
  using upstream = Bun.serve({ hostname: "127.0.0.1", port: 0, fetch: () => Response.json({ data: [] }) });
  await using vm = await modelVm(transport, upstream.url.origin);
  const leaving = new AbortController();
  const upload = () => vm.post("/v1/messages", { body: unending(), signal: leaving.signal }).then(({ status }) => status, () => "left");
  const all = [1, 2, 3, 4, 5].map(upload);
  expect(await Promise.race([...all, Bun.sleep(5_000)])).toBe(429);
  leaving.abort();
  expect((await Promise.all(all)).toSorted()).toEqual([429, "left", "left", "left", "left"]);
});

test("a VM counts each model upload once, however it ends, and nothing else it sends", async () => {
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      return (await request.text()).includes("tools/list") ? Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } }) : new Response(null, { status: 404 });
    },
  });
  await using vm = await modelVm("T3", upstream.url.origin);
  vm.models.handle = async (request) => {
    await request.arrayBuffer();
    return new Response();
  };
  const MiB = 1024 * 1024;
  const { port } = new URL(vm.base);
  const list = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list", params: { padding: "x".repeat(15 * MiB) } });
  const hold = async (path: string, token: string, count: number, size = 15 * MiB) => {
    const open = Array.from({ length: count }, () => request({ host: "127.0.0.1", port, path, method: "POST", headers: { authorization: `Bearer ${token}` } }).on("error", () => {}));
    await Promise.all(open.map((upload) => new Promise((resolve) => upload.write(Buffer.alloc(size), resolve))));
    await Bun.sleep(100);
    return () => {
      for (const upload of open) upload.destroy();
      return Bun.sleep(100);
    };
  };
  const post = (size: number, path = "/models/v1/messages") => spelled(port, path, vm.token, Buffer.alloc(size));
  const expectFullBudget = async () => {
    const leave = await hold("/mcp/../models/v1/messages", vm.token, 4);
    expect([await post(5 * MiB), await post(3 * MiB), await post(5 * MiB, "/mcp/../models/v1/messages")]).toEqual([429, 200, 429]);
    expect(await spelled(port, "/models/../mcp/work", vm.mcpToken, list)).toBe(200);
    await leave();
  };
  const leaveMcp = await hold("/models/../mcp/work", vm.mcpToken, 5);
  await expectFullBudget();
  await leaveMcp();
  expect(await post(15 * MiB)).toBe(200);
  await (await hold("/models/v1/messages", vm.token, 1, 17 * MiB))();
  expect(await spelled(port, "/models/v1/messages", "wrong", Buffer.alloc(15 * MiB))).toBe(403);
  for (const pump of vm.t.pumps) pump.pause();
  const leaving = new AbortController();
  const waiting = [1, 2, 3, 4].map(() => vm.post("/v1/messages", { body: new Uint8Array(15 * MiB), signal: leaving.signal }).catch(() => "left"));
  await Bun.sleep(500);
  leaving.abort();
  expect(await Promise.all(waiting)).toEqual(["left", "left", "left", "left"]);
  for (const pump of vm.t.pumps) pump.resume();
  await expectFullBudget();
  expect(vm.t.pumps.size).toBe(1);
}, 20_000);

async function slowVm(address: string) {
  const queued = { bytes: 0, most: 0 };
  const media = Backend.prototype.media;
  const spy = spyOn(Backend.prototype, "media").mockImplementation(async function (this: Backend, ...args) {
    const socket = await media.apply(this, args);
    const send = socket.send.bind(socket);
    Object.defineProperty(socket, "bufferedAmount", { get: () => queued.bytes });
    socket.send = (data) => {
      if (queued.bytes) queued.bytes += (data as Uint8Array).byteLength;
      queued.most = Math.max(queued.most, queued.bytes);
      send(data);
    };
    return socket;
  });
  try {
    return { vm: await modelVm("T3", address), queued };
  } finally {
    spy.mockRestore();
  }
}

test("answers wait for a slow connection to the VM, however large their parts, and never end its tunnel", async () => {
  const MiB = 1024 * 1024;
  const large = Buffer.alloc(40 * MiB);
  for (let i = 0; i + 4 <= large.length; i += 4096) large.writeUInt32LE(i, i);
  let asked = 0;
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      if (!(await request.text()).includes("tools/list")) return new Response(null, { status: 404 });
      asked++;
      return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } });
    },
  });
  const { vm: slow, queued } = await slowVm(upstream.url.origin);
  await using vm = slow;
  let left = 0;
  let body: Uint8Array = large.subarray(0, 128 * 1024);
  vm.models.handle = async (request) => {
    await request.arrayBuffer();
    asked++;
    if (request.url.endsWith("/responses")) return new Response(new ReadableStream({ start: (stream) => stream.enqueue(body), cancel: () => void left++ }));
    return new Response(new ReadableStream({ start: (stream) => (stream.enqueue(body), stream.close()) }));
  };
  const hash = (bytes: Uint8Array) => new Bun.CryptoHasher("sha256").update(bytes).digest("hex");

  const full = 32 * MiB - 64 * 1024;
  queued.bytes = full;
  const model = vm.post("/v1/messages");
  const mcp = vm.askMcp();
  while (asked < 2) await Bun.sleep(5);
  const leaving = new AbortController();
  const gone = await vm.post("/v1/responses", { signal: leaving.signal });
  leaving.abort();
  await gone.arrayBuffer().catch(() => {});
  while (left < 1) await Bun.sleep(5);
  expect(queued.most).toBeLessThan(32 * MiB);
  queued.bytes = 0;
  expect(hash(await (await model).bytes())).toBe(hash(body));
  expect(await (await mcp).json()).toMatchObject({ result: { tools: [] } });

  queued.bytes = 1;
  queued.most = 0;
  body = large;
  const drain = setInterval(() => (queued.bytes = 1), 1);
  try {
    expect(hash(await (await vm.post("/v1/messages")).bytes())).toBe(hash(large));
  } finally {
    clearInterval(drain);
  }
  expect(queued.most).toBeLessThan(16 * MiB);

  queued.bytes = full;
  const dropped = (await vm.post("/v1/responses")).arrayBuffer().then(() => "ended", () => "dropped");
  vm.t.hub.fleet.emit("offline", "daytona");
  expect(await dropped).toBe("dropped");
  while (left < 2) await Bun.sleep(5);
  expect(vm.t.pumps.size).toBe(1);
}, 15_000);

test("uploads that agents leave are not kept on the VM while its connection is stuck", async () => {
  const probe = createServer().listen(0, "127.0.0.1");
  await new Promise((resolve) => probe.once("listening", resolve));
  const { port } = probe.address() as { port: number };
  await new Promise((resolve) => probe.close(resolve));
  const program = peerProgram("secret", "proof", port, "").replace("setsid nohup", Bun.which("setsid") ? "setsid nohup" : "nohup");
  const child = Bun.spawn(["bash", "-c", `${program}\necho " $!"`], { stdout: "pipe" });
  const [channel, pid] = (await new Response(child.stdout).text()).trim().split(/\s+/).map(Number);
  const memory = () => Number(Bun.spawnSync(["ps", "-o", "rss=", "-p", String(pid)]).stdout) / 1024;
  const bridge = connect(channel!, "127.0.0.1", () => bridge.write('{"secret":"secret"}\n'));
  try {
    await new Promise((resolve) => bridge.once("data", resolve));
    bridge.pause();
    const body = Buffer.alloc(15 * 1024 * 1024);
    const upload = async () => {
      const sent = request({ host: "127.0.0.1", port, path: "/models/v1/messages", method: "POST" }).on("error", () => {});
      await new Promise<void>((resolve) => sent.end(body, resolve));
      await Bun.sleep(50);
      return sent;
    };
    // The first fills the connection, so the others wait for it.
    (await upload()).destroy();
    await Bun.sleep(200);
    const before = memory();
    for (let i = 0; i < 20; i++) (await upload()).destroy();
    const staying = await upload();
    expect(memory() - before).toBeLessThan(150);

    const arrived: number[] = [];
    let line = "";
    const both = new Promise<void>((resolve) => bridge.setEncoding("utf8").on("data", (data: string) => {
      const lines = (line + data).split("\n");
      line = lines.pop()!;
      for (const text of lines) if (text.includes('"body"')) arrived.push((JSON.parse(text) as { id: number }).id);
      if (arrived.length === 2) resolve();
    }));
    bridge.resume();
    await both;
    expect(arrived).toEqual([1, 22]);
    staying.destroy();
  } finally {
    bridge.destroy();
  }
}, 15_000);

test("disconnecting the model hub ends uploads that are still on their way over SSH, and they count no more", async () => {
  using upstream = Bun.serve({
    hostname: "127.0.0.1", port: 0,
    fetch: async (request) => (request.method === "POST" && (await request.arrayBuffer()), Response.json({ data: [] })),
  });
  await using vm = await modelVm("SSH", upstream.url.origin);
  const leaving = new AbortController();
  const uploads = [1, 2, 3, 4, 5].map(() => vm.post("/v1/messages", { body: unending(), signal: leaving.signal }).then(({ status }) => status, () => "dropped"));
  try {
    expect(await Promise.race(uploads)).toBe(429);
    vm.models.disconnect();
    await vm.models.connect(upstream.url.origin, "hub-key");
    const next = vm.post("/v1/messages", { body: new Uint8Array(15 * 1024 * 1024) }).then(({ status }) => status);
    expect(await Promise.race([next, Bun.sleep(3_000)])).toBe(200);
  } finally {
    leaving.abort();
    await Promise.all(uploads);
  }
}, 15_000);

test.each(["disconnected", "replaced"])("model uploads still on a VM as the hub is %s over T3 end at once and count no more", async (change) => {
  const bodies: number[] = [];
  let answers!: ReadableStreamDefaultController<Uint8Array>;
  const mcpAnswer = Promise.withResolvers<void>();
  let mcpAsked = false;
  const listen = (first: boolean) => Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0,
    async fetch(request) {
      if (request.method === "GET") return Response.json({ data: [] });
      const body = await request.text();
      if (request.url.endsWith("/mcp")) {
        if (!body.includes("tools/list")) return new Response(null, { status: 404 });
        mcpAsked = true;
        await mcpAnswer.promise;
        return Response.json({ jsonrpc: "2.0", id: 1, result: { tools: [] } });
      }
      if (first) return new Response(new ReadableStream({ start: (controller) => void (answers = controller).enqueue(Buffer.from("first")) }));
      bodies.push(body.length);
      return Response.json({});
    },
  });
  using first = listen(true);
  using second = listen(false);
  await using vm = await modelVm("T3", first.url.origin);
  const MiB = 1024 * 1024;
  const running = (await vm.post("/v1/messages")).body!.getReader();
  const read = async () => new TextDecoder().decode((await running.read()).value);
  expect(await read()).toBe("first");
  const mcp = vm.askMcp();
  while (!mcpAsked) await Bun.sleep(5);

  const leaving = new AbortController();
  const old = vm.token;
  const outcome = (answer: Promise<Response>) => answer.then(({ status }) => status, () => "dropped");
  const upload = (body: RequestInit["body"]) => outcome(vm.post("/v1/messages", { body, signal: leaving.signal, headers: { authorization: `Bearer ${old}` } }));
  const settled = (all: Promise<unknown>[]) => Promise.race([Promise.all(all), Bun.sleep(3_000).then(() => "still open")]);
  const small = () => outcome(vm.post("/v1/messages", { body: new Uint8Array(6 * MiB) }));
  try {
    const idle = () => new ReadableStream<Uint8Array>({ start: (controller) => controller.enqueue(new Uint8Array(1)) });
    const large = [1, 2, 3, 4].map(() => upload(unending()));
    const spare = maxOpenRequests - large.length - 2;
    const reading = [...large, ...Array.from({ length: spare }, () => upload(idle()))];
    await Bun.sleep(300);
    expect(await small()).toBe(429);

    for (const pump of vm.t.pumps) pump.cork();
    if (change === "disconnected") vm.models.disconnect();
    await vm.models.connect(second.url.origin, "hub-key");
    let rest!: ReadableStreamDefaultController<Uint8Array>;
    const next = outcome(vm.post("/v1/messages", { body: new ReadableStream<Uint8Array>({ start: (controller) => void (rest = controller).enqueue(new Uint8Array(MiB)) }) }));
    await Bun.sleep(100);
    for (const pump of vm.t.pumps) pump.uncork();
    expect(await settled(reading)).toEqual(reading.map(() => 403));
    expect(await settled([upload(idle())])).toEqual([403]);
    expect(await small()).toBe(200);
    await vm.models.connect(second.url.origin, "other-key");
    await Bun.sleep(50);
    rest.enqueue(new Uint8Array(MiB));
    rest.close();
    expect(await next).toBe(200);
    expect(bodies).toEqual([6 * MiB, 2 * MiB]);

    const again = [1, 2, 3, 4].map(() => outcome(vm.post("/v1/messages", { body: unending(), signal: leaving.signal })));
    await Bun.sleep(300);
    expect(await small()).toBe(429);
    expect(await outcome(vm.post("/v1/messages", { body: new Uint8Array(3 * MiB) }))).toBe(200);
    leaving.abort();
    await Promise.all(again);

    if (change === "replaced") {
      answers.enqueue(Buffer.from("second"));
      expect(await read()).toBe("second");
    }
    mcpAnswer.resolve();
    expect((await mcp).status).toBe(200);
    expect(vm.t.pumps.size).toBe(1);
  } finally {
    leaving.abort();
    mcpAnswer.resolve();
    await running.cancel().catch(() => {});
  }
}, 20_000);

test("whole model uploads that wait on a VM for a slow connection end too as the hub is replaced", async () => {
  const bodies: number[] = [];
  const listen = (first: boolean) => Bun.serve({
    hostname: "127.0.0.1", port: 0,
    async fetch(request) {
      if (request.method === "POST") bodies.push(first ? -1 : (await request.arrayBuffer()).byteLength);
      return Response.json({ data: [] });
    },
  });
  using first = listen(true);
  using second = listen(false);
  await using vm = await modelVm("T3", first.url.origin);
  bodies.length = 0;
  const upload = (MiB: number) => vm.post("/v1/messages", { body: new Uint8Array(MiB * 1024 * 1024) }).then(({ status }) => status, () => "dropped");
  for (const pump of vm.t.pumps) pump.pause();
  const old = [1, 2, 3, 4].map(() => upload(15));
  await Bun.sleep(500);
  await vm.models.connect(second.url.origin, "hub-key");
  const ended: unknown[] = [];
  for (const answer of old) void answer.then((status) => ended.push(status));
  const waitingForDrain = old.length - 1;
  for (let i = 0; i < 400 && ended.length < waitingForDrain; i++) await Bun.sleep(5);
  expect(ended).toEqual([403, 403, 403]);
  const next = [upload(15), upload(15), upload(15), upload(15)];
  await Bun.sleep(300);
  for (const pump of vm.t.pumps) pump.resume();
  expect(await Promise.all(next)).toEqual([200, 200, 200, 200]);
  expect(await Promise.all(old)).toEqual([403, 403, 403, 403]);
  expect(bodies).toEqual([1, 2, 3, 4].map(() => 15 * 1024 * 1024));
  expect(vm.t.pumps.size).toBe(1);
}, 20_000);
