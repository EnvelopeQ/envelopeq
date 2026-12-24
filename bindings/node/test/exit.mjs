// Started by open.test.mjs: a worker is stopped while its server opens a request, and the process
// then ends although this thread still has a server.
import { isMainThread, parentPort, Worker } from "node:worker_threads";
import { EnvelopeServer } from "@envelopeq/node";
import { bytes, options, vectors } from "./support.mjs";

const { method, target, content_type, envelopeq_content_type, body } = vectors.vectors[0];
const clock = () => {
  parentPort.postMessage("open is running");
  return new Promise(() => {});
};
const server = new EnvelopeServer(options(isMainThread ? {} : { clock, callbackTimeoutMs: 500 }));

if (isMainThread) {
  globalThis.server = server;
  const worker = new Worker(new URL(import.meta.url));
  await new Promise((resolve, reject) => {
    worker.once("message", resolve);
    worker.once("error", reject);
  });
  await worker.terminate();
  // Past the timeout of the callback: the thread of the open now settles a promise that is gone.
  await new Promise((resolve) => setTimeout(resolve, 1000));
  console.log("done");
} else {
  server.open({
    method,
    target,
    contentType: content_type,
    envelopeqContentType: envelopeq_content_type,
    body: bytes(body),
  });
}
