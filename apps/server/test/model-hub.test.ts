import { afterEach, expect, test } from "bun:test";
import { InvalidSignIn } from "../src/agent-auth/profiles.ts";
import { openDatabase } from "../src/bun/sqlite.ts";
import { ModelHub } from "../src/models/hub.ts";
import { Secrets } from "../src/settings.ts";
import { testEncryption } from "./key.ts";

const key = "hub-key";
const servers: ReturnType<typeof Bun.serve>[] = [];
const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
  for (const server of servers.splice(0)) void server.stop(true);
});

interface Asked {
  route: string;
  headers: Headers;
  body: string;
}

/** A CLIProxyAPI that lists its models for the right key. `answer` is for everything else. */
function fakeHub(answer: (request: Request) => Response = () => Response.json({ ok: true })) {
  const asked: Asked[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(request) {
      const { pathname, search } = new URL(request.url);
      asked.push({ route: `${request.method} ${pathname}${search}`, headers: request.headers, body: await request.text() });
      if (request.headers.get("authorization") !== `Bearer ${key}`) return Response.json({ error: "Invalid API key" }, { status: 401 });
      return pathname === "/v1/models" ? Response.json({ data: [] }) : answer(request);
    },
  });
  servers.push(server);
  return { asked, server, address: server.url.origin };
}

function modelHub(errorMs?: number) {
  const db = openDatabase(":memory:");
  const secrets = new Secrets(db, testEncryption);
  return { db, secrets, hub: new ModelHub(secrets, errorMs) };
}

function fakeFetch() {
  const urls: string[] = [];
  globalThis.fetch = (async (url: string | URL | Request) => {
    urls.push(String(url));
    return Response.json({ data: [] });
  }) as typeof fetch;
  return urls;
}

const post = (path: string, headers: Record<string, string> = {}) => new Request(`http://127.0.0.1:21000${path}`, { method: "POST", headers, body: "{}" });

test("the hub's address works with or without /v1, and its key is kept encrypted and never shown", async () => {
  const { asked, address } = fakeHub();
  const { db, hub } = modelHub();
  for (const typed of [address, `${address}/`, `${address}/v1`, `${address}/v1/`]) {
    hub.disconnect();
    await hub.connect(typed, key);
    expect(hub.info()).toEqual({ url: address });
  }
  expect(asked.map(({ route }) => route)).toEqual(Array(4).fill("GET /v1/models"));
  expect(JSON.stringify([db.all("SELECT * FROM secrets"), hub.info()])).not.toContain(key);
});

test("an address or key that does not work is refused, and the hub in use stays", async () => {
  const { address } = fakeHub();
  const page = fakeHub();
  page.server.reload({ fetch: () => new Response("<html>", { headers: { "content-type": "text/html" } }) });
  const moved = fakeHub();
  moved.server.reload({ fetch: () => Response.redirect(`${address}/v1/models`, 307) });
  const answers = (response: () => Response) => {
    const other = fakeHub();
    other.server.reload({ fetch: response });
    return other.address;
  };
  const { hub } = modelHub();
  await hub.connect(address, key);
  const refusals: [string, string, string][] = [
    [answers(() => new Response("Forbidden", { status: 403 })), key, "answered 403"],
    [answers(() => new Response("OK")), key, "did not answer with a list of models"],
    [answers(() => Response.json({ status: "ok" })), key, "did not answer with a list of models"],
    [answers(() => Response.json(null)), key, "did not answer with a list of models"],
    [answers(() => Response.json({ data: [] }, { status: 202 })), key, "did not answer with a list of models"],
    [address, "wrong", "rejected that token"],
    [page.address, key, "answered with a web page"],
    [moved.address, key, "answered 307"],
    ["http://127.0.0.1:1", key, "Could not reach 127.0.0.1:1"],
    ["localhost:8317", key, "must start with https:// or http://"],
  ];
  for (const [url, secret, reason] of refusals) {
    const refused = await hub.connect(url, secret).catch((error: unknown) => error);
    expect(refused).toBeInstanceOf(InvalidSignIn);
    expect((refused as Error).message).toContain(reason);
  }
  expect(hub.info()).toEqual({ url: address });
});

test("plain HTTP is for this computer only, and nothing is sent to another one over it", async () => {
  const asked = fakeFetch();
  const { hub, secrets } = modelHub();
  const remote = ["hub.example.test:8317", "127.server.invalid", "127.0.0.1.example.test", "localhost.example.test", "192.168.1.2:8317", "0.0.0.0:8317", "[::]:8317", "[::ffff:127.0.0.1]:8317"];
  for (const host of remote) {
    const refused = await hub.connect(`http://${host}`, key).catch((error: unknown) => error);
    expect([host, refused]).toEqual([host, expect.any(InvalidSignIn)]);
    expect((refused as Error).message).toContain("https://");
  }
  secrets.set("models.hub", JSON.stringify({ url: "http://hub.example.test:8317", key }));
  const answer = await hub.handle(post("/models/v1/messages"));
  expect([answer.status, await answer.json()]).toMatchObject([403, { error: { message: expect.stringContaining("HTTPS") } }]);
  expect(hub.connection()).toBeDefined();
  expect(asked).toEqual([]);

  for (const address of ["https://hub.example.test", "https://127.server.invalid", "http://localhost:8317", "http://127.0.0.1:8317", "http://127.1:8317", "http://127.9.8.7", "http://[::1]:8317"]) {
    asked.length = 0;
    await hub.connect(address, key);
    expect((await hub.handle(post("/models/v1/messages"))).status).toBe(200);
    const { origin } = new URL(address);
    expect(asked).toEqual([`${origin}/v1/models`, `${origin}/v1/messages`]);
  }
});

test("the newest change wins over a check that is still running, which then says so", async () => {
  const { address } = fakeHub();
  const slow = fakeHub();
  let answer = Promise.withResolvers<void>();
  slow.server.reload({ fetch: () => answer.promise.then(() => Response.json({ data: [] })) });
  const { hub } = modelHub();
  await hub.connect(address, key);
  const overtaken = async (change: () => unknown) => {
    answer = Promise.withResolvers();
    const checking = hub.connect(slow.address, key).catch((error: unknown) => error);
    await change();
    answer.resolve();
    expect(await checking).toBeInstanceOf(InvalidSignIn);
  };
  await overtaken(() => hub.disconnect());
  expect(hub.info()).toBeNull();
  await overtaken(() => hub.connect(address, key));
  expect(hub.info()).toEqual({ url: address });
  await overtaken(() => hub.connect("localhost:8317", key).catch(() => {}));
  expect(hub.info()).toEqual({ url: address });
});

test("a VM reaches only the model requests, however it spells the path", async () => {
  const { asked, address } = fakeHub();
  const { hub } = modelHub();
  await hub.connect(address, key);
  asked.length = 0;
  const allowed = ["/v1/messages?beta=true", "/v1/messages/count_tokens", "/v1/responses", "/v1/responses/compact"];
  for (const path of allowed) expect((await hub.handle(post(`/models${path}`))).status).toBe(200);
  expect((await hub.handle(new Request("http://127.0.0.1:21000/models/v1/models?client_version=1"))).status).toBe(200);
  const reached = [...allowed.map((path) => `POST ${path}`), "GET /v1/models?client_version=1"];
  expect(asked.map(({ route }) => route)).toEqual(reached);

  for (const path of [
    "/models/v0/management/config",
    "/models/v1/../v0/management/config",
    "/models/v1/%2e%2e/v0/management/config",
    "/models/v1/messages/../../v0/management/config",
    "/models/v1/messages/..%2f..%2f..%2fv0/management/config",
    "/models/v1%2Fmessages",
    "/models//v1/messages",
    "/models/v1/messages/",
    "/models/v1/messages;/v0/management",
    "/models/v1\\..\\v0\\management\\config",
    "/models/v1/chat/completions",
    "/modelsX/v1/messages",
    "/v1/messages",
  ]) expect([path, (await hub.handle(post(path))).status]).toEqual([path, 404]);
  expect((await hub.handle(new Request("http://127.0.0.1:21000/models/v1/messages"))).status).toBe(404);
  expect(asked).toHaveLength(reached.length);
});

test("a request without a length is read no further than one may be", async () => {
  const { asked, address } = fakeHub();
  const { hub } = modelHub();
  await hub.connect(address, key);
  const MiB = 1024 * 1024;
  let read = 0;
  const body = new ReadableStream<Uint8Array>({ pull: (controller) => (read++ < 40 ? controller.enqueue(new Uint8Array(MiB)) : controller.close()) }, { highWaterMark: 0 });
  const answer = await hub.handle(new Request("http://127.0.0.1:21000/models/v1/messages", { method: "POST", body }));
  expect([answer.status, await answer.json()]).toMatchObject([413, { error: { message: expect.stringContaining("16 MB") } }]);
  expect(read).toBeLessThanOrEqual(18);
  expect(asked).toHaveLength(1);
});

test("the hub's key takes the place of whatever sign-in the VM sent", async () => {
  const { asked, address } = fakeHub();
  const { hub } = modelHub();
  await hub.connect(address, key);
  await hub.handle(post("/models/v1/messages", { authorization: "Bearer vm-token", "x-api-key": "vm-token", cookie: "a=vm-token", "anthropic-beta": "one,two", "session-id": "s1" }));
  const { headers, body } = asked.at(-1)!;
  expect(Object.fromEntries(headers)).toMatchObject({ authorization: `Bearer ${key}`, host: new URL(address).host, "anthropic-beta": "one,two", "session-id": "s1" });
  expect(JSON.stringify(Object.fromEntries(headers))).not.toContain("vm-token");
  expect(body).toBe("{}");
});

test("a compressed answer arrives readable, and an error keeps its status and text", async () => {
  const { address } = fakeHub((request) =>
    request.url.endsWith("/responses")
      ? new Response(Bun.gzipSync(Buffer.from("plain")), { headers: { "content-encoding": "gzip", "x-request-id": "r1" } })
      : Response.json({ error: { message: "Slow down" } }, { status: 429, headers: { "retry-after": "3" } }),
  );
  const { hub } = modelHub();
  await hub.connect(address, key);
  const answer = await hub.handle(post("/models/v1/responses"));
  expect([await answer.text(), answer.headers.get("content-encoding"), answer.headers.get("x-request-id")]).toEqual(["plain", null, "r1"]);
  const limited = await hub.handle(post("/models/v1/messages"));
  expect([limited.status, limited.headers.get("retry-after"), await limited.json()]).toEqual([429, "3", { error: { message: "Slow down" } }]);
});

test("a hub that is gone, moved or disconnected gives an error the agent can show, without its address or key", async () => {
  const elsewhere = fakeHub();
  const { server, address } = fakeHub(() => Response.redirect(`${elsewhere.address}/v1/messages`, 307));
  const { hub } = modelHub();
  await hub.connect(address, key);
  const failure = async () => {
    const response = await hub.handle(post("/models/v1/messages"));
    const text = await response.text();
    expect(text).not.toMatch(new RegExp([key, address, elsewhere.address].map((part) => part.replace("http://", "")).join("|")));
    expect((JSON.parse(text) as { error: { message: string } }).error.message).toContain("CLIProxyAPI");
    return [response.status, response.headers.get("location")];
  };
  expect(await failure()).toEqual([502, null]);
  expect(elsewhere.asked).toEqual([]);
  await server.stop(true);
  expect(await failure()).toEqual([502, null]);
  hub.disconnect();
  expect(await failure()).toEqual([410, null]);
});

test("a hub that repeats its key in a header or an error does not give it to the VM", async () => {
  const { address } = fakeHub((request) =>
    Response.json({ error: { message: `No access for ${key}` } }, { status: 403, headers: { "x-sent": request.headers.get("authorization")!, "request-id": "r1" } }),
  );
  const { hub } = modelHub();
  await hub.connect(address, key);
  const answer = await hub.handle(post("/models/v1/messages"));
  expect([answer.status, answer.headers.get("x-sent"), answer.headers.get("request-id"), await answer.json()]).toEqual([403, null, "r1", { error: { message: "No access for [hidden]" } }]);
});

test("a hub's error does not give its key to the VM in escaped JSON either", async () => {
  const odd = 'hub"key/1';
  const escaped = { least: 'hub\\"key/1', slashes: 'hub\\"key\\/1', codes: "\\u0068ub\\u0022key\\u002f1" };
  for (const [name, spelling] of Object.entries(escaped)) {
    const body = `{"error":{"message":"No access for ${spelling}"}}`;
    expect(JSON.parse(body).error.message).toBe(`No access for ${odd}`);
    const other = fakeHub();
    other.server.reload({ fetch: (request) => (request.method === "GET" ? Response.json({ data: [] }) : new Response(body, { status: 401 })) });
    const { hub } = modelHub();
    await hub.connect(other.address, odd);
    const answer = await hub.handle(post("/models/v1/messages"));
    expect([name, await answer.json()]).toEqual([name, { error: { message: "No access for [hidden]" } }]);
  }
});

function erring(pull: (stream: ReadableStreamDefaultController<Uint8Array>) => void | Promise<void>, status = 503) {
  const ended = Promise.withResolvers<string>();
  const { address } = fakeHub(() => new Response(new ReadableStream({ pull, cancel: () => ended.resolve("cancelled") }), { status, headers: { "content-type": "text/plain", "retry-after": "7" } }));
  return { address, ended: Promise.race([ended.promise, Bun.sleep(2_000).then(() => "still open")]) };
}
const within = <T>(answer: Promise<T>) => Promise.race([answer, Bun.sleep(2_000).then(() => { throw new Error("The hub never answered."); })]);

test("an error too long or too slow to read keeps its status, but none of its text", async () => {
  const MiB = 1024 * 1024;
  let sent = 0;
  const long = erring((stream) => {
    if (sent >= 64 * MiB) return stream.close();
    stream.enqueue(Buffer.alloc(MiB / 16, `${key} `));
    sent += MiB / 16;
  });
  let started = false;
  const slow = erring((stream) => {
    if (started) return new Promise(() => {});
    started = true;
    stream.enqueue(Buffer.from(`No access for ${key.slice(0, 4)}`));
  });
  for (const { address, ended } of [long, slow]) {
    const { hub } = modelHub(address === slow.address ? 50 : undefined);
    await hub.connect(address, key);
    const answer = await within(hub.handle(post("/models/v1/messages")));
    const text = await answer.text();
    expect([answer.status, answer.headers.get("retry-after"), answer.headers.get("content-type")]).toEqual([503, "7", "application/json"]);
    expect(text.length).toBeLessThan(500);
    expect(text).not.toContain(key.slice(0, 4));
    expect((JSON.parse(text) as { error: { message: string } }).error.message).toContain("CLIProxyAPI");
    expect(await ended).toBe("cancelled");
  }
  expect(sent).toBeLessThan(16 * MiB);
});

test("a disconnect or an agent that leaves ends an error that is still on its way", async () => {
  for (const leaves of [false, true]) {
    const reading = Promise.withResolvers<void>();
    let started = false;
    const slow = erring((stream) => {
      if (started) return reading.resolve(), new Promise(() => {});
      started = true;
      stream.enqueue(Buffer.from("Slow"));
    });
    const { hub } = modelHub();
    await hub.connect(slow.address, key);
    const agent = new AbortController();
    const answer = hub.handle(new Request(post("/models/v1/messages"), { signal: agent.signal }));
    await reading.promise;
    await Bun.sleep(20);
    if (leaves) agent.abort();
    else hub.disconnect();
    const { status } = await within(answer);
    if (!leaves) expect(status).toBe(410);
    expect(await slow.ended).toBe("cancelled");
  }
});

test("the error timeout does not interrupt a successful stream", async () => {
  const { address } = erring(async (stream) => {
    await Bun.sleep(150);
    stream.enqueue(Buffer.from("late"));
    stream.close();
  }, 200);
  const { hub } = modelHub(50);
  await hub.connect(address, key);
  expect(await (await hub.handle(post("/models/v1/messages"))).text()).toBe("late");
});
