/**
 * The part of a node-redis client that {@link RedisReplayGuard} uses. `createClient()` and
 * `createCluster()` of the `redis` package fit.
 */
export interface RedisClient {
  /** Runs a Lua script. */
  eval(script: string, options: { keys: string[]; arguments: string[] }): Promise<unknown>;
  /** Reads a section of the server information. A cluster client asks one of its nodes. */
  info(section: string): Promise<unknown>;
}

/** The answer of {@link RedisReplayGuard.insert} (spec 3.7.2). */
export type InsertResult = "inserted" | "present" | "unavailable";

/** Options of {@link RedisReplayGuard.create}. */
export interface RedisReplayGuardOptions {
  /**
   * How many unexpired entries a partition can hold. An entry lives for up to 15 minutes.
   * `unsigned` is shared by all unsigned requests of a service and has no default: size it for
   * 15 minutes of their peak rate. `device` is for each device; the default is 1000.
   */
  quotas: { unsigned: number; device?: number };
  /** Start of every key, without `{` or `}`. The default is `envelopeq`. */
  prefix?: string;
  /** How long to wait for Redis, in milliseconds. The default is 1000. */
  timeoutMs?: number;
  /**
   * Set it when Redis does not show its `maxmemory_policy`, as some managed services do, and you
   * have checked that it is `noeviction`. It also lets `create` pass when it cannot reach Redis.
   * A policy that `create` can read is still checked.
   */
  assumeNoEviction?: boolean;
}

// KEYS: entry, partition. ARGV: expiresAt, expiresAt + 1, quota, request ID.
// Every check comes before the first write, and Redis runs the script as one atomic operation.
// SET has to be the first write: a full Redis refuses it, but once a script has written anything,
// Redis lets its other writes through.
const INSERT = `
local now = redis.call('TIME')[1]
if tonumber(now) > tonumber(ARGV[1]) then return -1 end
if redis.call('EXISTS', KEYS[1]) == 1 then return 0 end
if redis.call('ZCOUNT', KEYS[2], now, '+inf') >= tonumber(ARGV[3]) then return -1 end
redis.call('SET', KEYS[1], '1', 'EXAT', ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[2], '-inf', '(' .. now)
redis.call('ZADD', KEYS[2], ARGV[1], ARGV[4])
local last = redis.call('ZREVRANGE', KEYS[2], 0, 0, 'WITHSCORES')[2]
redis.call('EXPIREAT', KEYS[2], string.format('%.0f', tonumber(last) + 1))
return 1
`;

/**
 * A replay cache in Redis 6.2 or newer that keeps the `ReplayGuard` contract of spec 3.7.2.
 *
 * All server instances of a service must use the same Redis, and the client must be created with
 * `disableOfflineQueue: true` and a `commandsQueueMaxLength` (for a cluster, in `defaults`). The
 * README says why and lists what else the operator has to ensure.
 *
 * @example
 * const guard = await RedisReplayGuard.create(client, { quotas: { unsigned: 50_000 } });
 */
export class RedisReplayGuard {
  readonly #client: RedisClient;
  readonly #prefix: string;
  readonly #timeoutMs: number;
  readonly #quotas: { unsigned: number; device: number };

  private constructor(client: RedisClient, options: RedisReplayGuardOptions) {
    const { quotas, prefix = "envelopeq", timeoutMs = 1000 } = options;
    const { unsigned, device = 1000 } = quotas;
    if (![unsigned, device].every((quota) => Number.isSafeInteger(quota) && quota >= 0)) {
      throw new TypeError("quotas must be whole numbers, 0 or more");
    }
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs >= 2 ** 31) {
      throw new TypeError("timeoutMs must be a whole number from 1 to 2147483647");
    }
    // Braces would move the hash tag that keeps both keys of a call in one cluster slot.
    if (/[{}]/.test(prefix)) throw new TypeError("prefix must not contain { or }");
    this.#client = client;
    this.#prefix = prefix;
    this.#timeoutMs = timeoutMs;
    this.#quotas = { unsigned, device };
  }

  /**
   * Checks the options and that Redis never evicts entries, and returns the guard. It rejects if
   * `maxmemory_policy` is not `noeviction`, or cannot be read and `assumeNoEviction` is not set.
   */
  static async create(
    client: RedisClient,
    options: RedisReplayGuardOptions,
  ): Promise<RedisReplayGuard> {
    const guard = new RedisReplayGuard(client, options);
    const info = await guard.#ask(async () => client.info("memory"));
    const policy = /^maxmemory_policy:(\S+)/m.exec(typeof info === "string" ? info : "")?.[1];
    if (policy === undefined && !options.assumeNoEviction) {
      throw new Error("cannot read the Redis maxmemory_policy; see assumeNoEviction");
    }
    if (policy !== undefined && policy !== "noeviction") {
      throw new Error("the Redis maxmemory_policy must be noeviction");
    }
    return guard;
  }

  /**
   * Records `requestId` (16 bytes) for `service` until `expiresAt` (Unix seconds) has passed,
   * unless it is already there in any partition. `partition` is the 16-byte device ID, or
   * `unsigned`.
   *
   * It never rejects. Whatever keeps it from recording the ID gives `unavailable`: a full
   * partition, an error, no answer in time, or an `expiresAt` that has already passed in Redis.
   */
  async insert(
    service: Uint8Array,
    partition: "unsigned" | Uint8Array,
    requestId: Uint8Array,
    expiresAt: number,
  ): Promise<InsertResult> {
    const signed = partition !== "unsigned";
    if (
      !(service instanceof Uint8Array && service.length > 0) ||
      !(requestId instanceof Uint8Array && requestId.length === 16) ||
      (signed && !(partition instanceof Uint8Array && partition.length === 16)) ||
      !Number.isSafeInteger(expiresAt)
    ) {
      return "unavailable";
    }
    const id = base64url(requestId);
    const scope = `${this.#prefix}:{${base64url(service)}}`;
    const keys = [`${scope}:r:${id}`, `${scope}:p:${signed ? base64url(partition) : partition}`];
    const quota = signed ? this.#quotas.device : this.#quotas.unsigned;
    const args = [expiresAt, BigInt(expiresAt) + 1n, quota, id].map(String);
    const answer = await this.#ask(() => this.#client.eval(INSERT, { keys, arguments: args }));
    return answer === 1 ? "inserted" : answer === 0 ? "present" : "unavailable";
  }

  /**
   * The answer of Redis, or `undefined` after an error or the timeout. The error is dropped,
   * because its text can contain the arguments. A late answer is ignored: the request may then
   * be recorded although it was not run, which spec 3.6.2 allows.
   */
  async #ask(command: () => Promise<unknown>): Promise<unknown> {
    let timer: NodeJS.Timeout | undefined;
    const timeout = new Promise<undefined>((resolve) => {
      timer = setTimeout(resolve, this.#timeoutMs, undefined);
    });
    try {
      return await Promise.race([command(), timeout]);
    } catch {
      return undefined;
    } finally {
      clearTimeout(timer);
    }
  }
}

function base64url(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("base64url");
}
