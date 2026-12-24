import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const file = fileURLToPath(new URL("compose.yaml", import.meta.url));
// One project per test process, so test files can run at the same time.
const project = `envelopeq-node-http-${process.pid}`;
const compose = (...args: string[]) =>
  execFileSync("docker", ["compose", "-p", project, "-f", file, ...args], {
    encoding: "utf8",
    timeout: 120_000, // a Docker that hangs fails the test
    stdio: ["ignore", "pipe", "inherit"],
  });

/** Starts a Redis in Docker on a free port of 127.0.0.1 and returns its URL. */
export function startRedis(): string {
  compose("--progress", "quiet", "up", "-d", "--wait");
  return `redis://${compose("port", "redis", "6379").trim()}`;
}

/** Removes the Redis that {@link startRedis} started. */
export function stopRedis(): void {
  compose("--progress", "quiet", "down", "-v");
}
