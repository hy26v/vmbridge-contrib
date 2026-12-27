import type { Driver } from "../providers/index.ts";
import type { Box } from "../providers/types.ts";
import type { Backend } from "../vm/backend.ts";
import { maxUploadBytes } from "./attachments.ts";
import { peerChannel, type BudgetForPath, type ModelRoute } from "./peer-channel.ts";

/** How to open a port on a VM: its own SSH forwards it where the provider has that, and T3 on the VM everywhere else. */
export type LoopbackHost = { sandboxId: string; reverse: NonNullable<Driver["reverse"]> } | { box: Box; backend: Backend };

type Receive = (request: Request) => Promise<Response>;

/** SSH delivers a stream, so reserve bytes as they arrive. The T3 channel receives a complete body. */
async function receiveWithBudget(request: Request, receive: Receive, budgetFor?: BudgetForPath): Promise<Response> {
  const open = budgetFor?.(new URL(request.url).pathname);
  if (!open || !request.body) return receive(request);
  let size = 0;
  let full = false;
  let ended = false;
  const end = () => {
    ended = true;
    open.release(size);
    size = 0;
  };
  const body = request.body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, stream) {
      if (ended) return stream.terminate();
      full = !open.take(chunk.length);
      if (full) return stream.error(new Error("The VM has too many requests open."));
      size += chunk.length;
      stream.enqueue(chunk);
    },
  }));
  let answer: Response | undefined;
  try {
    answer = await receive(new Request(request, { body }));
  } catch (error) {
    if (!full) throw error;
  } finally {
    if (full || !answer?.body) end();
  }
  if (full || !answer) return new Response(null, { status: 429 });
  if (!answer.body) return answer;
  const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
  void answer.body.pipeTo(writable, { signal: request.signal }).catch(() => {}).finally(end);
  return new Response(readable, answer);
}

/** Opens a port on a VM's loopback that VM Bridge answers, until `lifetime` ends. */
export async function openLoopback(host: LoopbackHost, port: number, receive: Receive, lifetime: AbortController, models?: ModelRoute): Promise<void> {
  if ("box" in host) {
    await peerChannel(host.box, host.backend, { port, receive, models }, lifetime);
    return;
  }
  const server = Bun.serve({
    hostname: "127.0.0.1", port: 0, idleTimeout: 0, maxRequestBodySize: maxUploadBytes,
    fetch: (request) => receiveWithBudget(request, receive, models?.budgetFor),
  });
  lifetime.signal.addEventListener("abort", () => void server.stop(true), { once: true });
  const stop = await host.reverse(host.sandboxId, port, server.port!);
  if (lifetime.signal.aborted) stop();
  else lifetime.signal.addEventListener("abort", stop, { once: true });
}
