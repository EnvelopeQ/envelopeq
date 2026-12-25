import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, before, test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { createClient } from "redis";
import { type RedisClient, RedisReplayGuard, type RedisReplayGuardOptions } from "../src/redis.ts";
import { startRedis, stopRedis } from "./redis-server.ts";

let url: string;
const connect = () => createClient({ url }).on("error", () => {});
type Client = ReturnType<typeof connect>;
let client: Client;
let other: Client;

before(async () => {
  url = startRedis();
  client = connect();
  other = connect();
  await Promise.all([client.connect(), other.connect()]);
});

after(() => {
  for (const c of [client, other]) if (c?.isOpen) c.destroy();
  stopRedis();
});

const id = () => randomBytes(16);
const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
const entryKey = (service: Uint8Array, requestId: Uint8Array) =>
  `envelopeq:{${b64(service)}}:r:${b64(requestId)}`;
const partitionKey = (service: Uint8Array, partition: string) =>
  `envelopeq:{${b64(service)}}:p:${partition}`;
const storeTime = async () => Number((await client.sendCommand<string[]>(["TIME"]))[0]);
const guardWith = (
  options: Partial<RedisReplayGuardOptions> = {},
  on: RedisClient = client,
): Promise<RedisReplayGuard> =>
  RedisReplayGuard.create(on, { quotas: { unsigned: 100 }, ...options });

/**
 * Waits until a second of the store's clock has just begun, and returns it. Redis drops a key only
 * after the millisecond it expires in, so this returns a few milliseconds into the second.
 */
async function secondStart(): Promise<number> {
  const start = await storeTime();
  for (;;) {
    const now = await storeTime();
    await sleep(5);
    if (now > start) return now;
  }
}

test("a request ID is inserted once per service", async () => {
  const [guard, second] = await Promise.all([guardWith(), guardWith({}, other)]);
  const [service, requestId, device] = [id(), id(), id()];
  const expiresAt = (await storeTime()) + 600;
  assert.equal(await guard.insert(service, "unsigned", requestId, expiresAt), "inserted");
  assert.equal(await guard.insert(service, "unsigned", requestId, expiresAt), "present");
  assert.equal(await second.insert(service, "unsigned", requestId, expiresAt), "present");
  assert.equal(await second.insert(service, device, requestId, expiresAt), "present");
  assert.equal(await guard.insert(id(), "unsigned", requestId, expiresAt), "inserted");
});

test("one of 50 parallel inserts wins", async () => {
  const guards = await Promise.all([guardWith(), guardWith({}, other)]);
  const [service, requestId] = [id(), id()];
  const expiresAt = (await storeTime()) + 600;
  const answers = await Promise.all(
    Array.from({ length: 50 }, (_, i) =>
      guards[i % 2]?.insert(service, "unsigned", requestId, expiresAt),
    ),
  );
  assert.equal(answers.filter((a) => a === "inserted").length, 1);
  assert.equal(answers.filter((a) => a === "present").length, 49);
});

test("an entry is kept through the second it expires in, then frees its place", async () => {
  const guard = await guardWith({ quotas: { unsigned: 2 } });
  const [service, short, long] = [id(), id(), id()];
  const now = await secondStart();
  assert.equal(await guard.insert(service, "unsigned", long, now + 600), "inserted");
  assert.equal(await guard.insert(service, "unsigned", short, now), "inserted");
  assert.equal(await client.expireTime(entryKey(service, short)), now + 1);
  assert.equal(await client.expireTime(partitionKey(service, "unsigned")), now + 601);
  assert.equal(await guard.insert(service, "unsigned", short, now), "present");
  assert.equal(await guard.insert(service, "unsigned", id(), now + 600), "unavailable");

  await secondStart();
  assert.equal(await client.exists(entryKey(service, short)), 0);
  assert.equal(await guard.insert(service, "unsigned", id(), now + 600), "inserted");
  // The expired member is gone, not only left out of the count.
  assert.equal(await client.zCard(partitionKey(service, "unsigned")), 2);
  assert.equal(await guard.insert(service, "unsigned", id(), now + 600), "unavailable");
});

test("an expiry in the past is unavailable and writes nothing", async () => {
  const guard = await guardWith();
  const [service, requestId] = [id(), id()];
  const expiresAt = (await storeTime()) - 1;
  assert.equal(await guard.insert(service, "unsigned", requestId, expiresAt), "unavailable");
  const keys = [entryKey(service, requestId), partitionKey(service, "unsigned")];
  assert.equal(await client.exists(keys), 0);
});

test("each partition has its own quota", async () => {
  const guard = await guardWith({ quotas: { unsigned: 1, device: 2 } });
  const [service, first, device] = [id(), id(), id()];
  const expiresAt = (await storeTime()) + 600;
  const insert = (partition: "unsigned" | Uint8Array, requestId = id()) =>
    guard.insert(service, partition, requestId, expiresAt);
  assert.equal(await insert("unsigned", first), "inserted");
  assert.equal(await insert("unsigned"), "unavailable");
  assert.equal(await insert("unsigned", first), "present");
  assert.equal(await insert(device), "inserted");
  assert.equal(await insert(device), "inserted");
  assert.equal(await insert(device), "unavailable");
  assert.equal(await insert(id()), "inserted");
});

test("a Redis that is out of memory is unavailable and writes nothing", async () => {
  const guard = await guardWith();
  const [service, requestId] = [id(), id()];
  const expiresAt = (await storeTime()) + 600;
  await client.configSet("maxmemory", "1");
  try {
    assert.equal(await guard.insert(service, "unsigned", requestId, expiresAt), "unavailable");
    const keys = [entryKey(service, requestId), partitionKey(service, "unsigned")];
    assert.equal(await client.exists(keys), 0);
  } finally {
    await client.configSet("maxmemory", "0");
  }
});

test("the default device quota is 1000, and the prefix starts every key", async () => {
  const prefix = `test-${b64(id())}`;
  // A long timeout, so a slow machine cannot change the counts.
  const guard = await guardWith({ prefix, timeoutMs: 30_000 });
  const [service, device] = [id(), id()];
  const expiresAt = (await storeTime()) + 600;
  const answers = await Promise.all(
    Array.from({ length: 1001 }, () => guard.insert(service, device, id(), expiresAt)),
  );
  assert.equal(answers.filter((a) => a === "inserted").length, 1000);
  assert.equal(answers.filter((a) => a === "unavailable").length, 1);
  assert.equal(await client.zCard(`${prefix}:{${b64(service)}}:p:${b64(device)}`), 1000);
});

test("arguments the store cannot record are unavailable", async () => {
  const guard = await guardWith();
  const expiresAt = (await storeTime()) + 600;
  const insert = guard.insert.bind(guard);
  assert.equal(await insert(id(), "unsigned", randomBytes(15), expiresAt), "unavailable");
  assert.equal(await insert(id(), randomBytes(17), id(), expiresAt), "unavailable");
  assert.equal(await insert(new Uint8Array(), "unsigned", id(), expiresAt), "unavailable");
  // From JavaScript, without the type check.
  const text = "sixteen letters!" as unknown as Uint8Array;
  assert.equal(await insert(id(), text, id(), expiresAt), "unavailable");
  assert.equal(await insert(id(), "unsigned", text, expiresAt), "unavailable");
  for (const bad of [Number.NaN, 1.5, -1, 2 ** 53]) {
    assert.equal(await insert(id(), "unsigned", id(), bad), "unavailable");
  }
});

test("a store that fails is unavailable", async () => {
  const guard = await guardWith();
  const [service, requestId] = [id(), id()];
  const expiresAt = (await storeTime()) + 600;
  await client.set(partitionKey(service, "unsigned"), "wrong type");
  assert.equal(await guard.insert(service, "unsigned", requestId, expiresAt), "unavailable");
  assert.equal(await client.exists(entryKey(service, requestId)), 0);

  const closing = connect();
  await closing.connect();
  const closed = await guardWith({}, closing);
  closing.destroy();
  assert.equal(await closed.insert(id(), "unsigned", id(), expiresAt), "unavailable");

  for (const answer of [null, "1", 2, [1]]) {
    const odd = await guardWith(
      { assumeNoEviction: true },
      {
        eval: async () => answer,
        info: async () => "",
      },
    );
    assert.equal(await odd.insert(id(), "unsigned", id(), expiresAt), "unavailable");
  }
});

test("no answer within the timeout is unavailable, and a late answer is ignored", async () => {
  const guard = await guardWith({ timeoutMs: 100 });
  const [service, requestId] = [id(), id()];
  const expiresAt = (await storeTime()) + 600;
  await other.sendCommand(["CLIENT", "PAUSE", "1000", "ALL"]);
  const start = performance.now();
  assert.equal(await guard.insert(service, "unsigned", requestId, expiresAt), "unavailable");
  assert.ok(performance.now() - start < 900);
  // Redis runs the script after the pause: the request counts as recorded.
  assert.equal(await client.exists(entryKey(service, requestId)), 1);
});

test("create needs the noeviction policy", async () => {
  await client.configSet("maxmemory-policy", "allkeys-lru");
  try {
    await assert.rejects(guardWith(), /noeviction/);
    await assert.rejects(guardWith({ assumeNoEviction: true }), /noeviction/);
  } finally {
    await client.configSet("maxmemory-policy", "noeviction");
  }

  await client.sendCommand(["ACL", "SETUSER", "noinfo", "on", "nopass", "~*", "+@all", "-info"]);
  const limited = createClient({ url, username: "noinfo", password: "x" }).on("error", () => {});
  await limited.connect();
  try {
    await assert.rejects(guardWith({}, limited), /assumeNoEviction/);
    const guard = await guardWith({ assumeNoEviction: true }, limited);
    const expiresAt = (await storeTime()) + 600;
    assert.equal(await guard.insert(id(), "unsigned", id(), expiresAt), "inserted");
  } finally {
    limited.destroy();
  }
});

test("create rejects options that make no sense", async () => {
  for (const options of [
    { quotas: { unsigned: -1 } },
    { quotas: { unsigned: Number.NaN } },
    { quotas: { unsigned: 1, device: 1.5 } },
    { timeoutMs: 0 },
    { timeoutMs: 2 ** 31 },
    { prefix: "a{b}" },
  ]) {
    await assert.rejects(guardWith(options), TypeError);
  }
});
