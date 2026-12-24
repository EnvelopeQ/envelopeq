# EnvelopeQ server integrations for Node.js

Express and Fastify middleware and a Redis replay cache (T3.5, #27). Work in progress: only the
replay cache is here. Nothing uses it yet, because the Node binding (T3.4, #26) cannot open a request yet. The
package is not published to npm; `private: true` stays until the release pipeline exists.

## Redis replay guard

`RedisReplayGuard` keeps the `ReplayGuard` contract of spec 3.7.2 with a
[node-redis](https://github.com/redis/node-redis) client and Redis 6.2 or newer.

```ts
import { RedisReplayGuard } from "@envelopeq/server/redis";
import { createClient } from "redis";

const client = createClient({ url, disableOfflineQueue: true, commandsQueueMaxLength: 1000 });
client.on("error", onRedisError);
await client.connect();
const guard = await RedisReplayGuard.create(client, { quotas: { unsigned: 50_000 } });
```

- It fails closed: an error, a full partition or no answer within `timeoutMs` (1000 by default)
  is `unavailable`, and the server then refuses the request with E407.
- Each device can have 1000 unexpired entries by default, about one request a second for the
  15 minutes an entry can live. All unsigned requests of a service share the `unsigned` quota,
  which you have to choose.
- `create` refuses a Redis whose `maxmemory_policy` is not `noeviction`, because any other policy
  can drop entries that have not expired. If your Redis hides the policy, check it yourself and
  set `assumeNoEviction`.
- Create the client with both `disableOfflineQueue: true` and `commandsQueueMaxLength`. `timeoutMs`
  ends the wait, not the command: node-redis keeps it, and Redis can still run it later, so requests
  that were already refused use up memory and the quotas. The first option refuses commands while
  the client is disconnected. The second limits how many can wait while the connection is open but
  Redis does not answer; the default is no limit. Your peak number of requests in `timeoutMs` is
  enough, plus whatever else uses the client.
- With `createCluster`, set both options in `defaults`, not in `rootNodes`: the connections to the
  discovered nodes take their options only from there. The limit is then per node.

The code cannot check these, so you have to:

- **One Redis for a service.** All server instances of a service use the same Redis, database
  number and `prefix`. Otherwise a replay sent to another instance is accepted.
- **No eviction, everywhere and always.** `create` reads the policy once, from one node. Keep
  `noeviction` on every cluster node and on every replica that can take over.
- **Moving cluster slots.** While the slot of a service moves to another node, Redis can answer
  `TRYAGAIN`, which node-redis does not retry. New requests of that service can then be refused with
  E407 until the move is done.
- **Clocks.** The servers and Redis keep their clocks within 300 seconds of each other, for
  example with NTP.
- **Lost writes.** Redis replicates asynchronously. A failover, or a restart without
  `appendfsync always`, can lose the latest entries, and a request whose entry is lost can be
  replayed until its timestamp is too old. The same goes for `FLUSHDB` and for restoring a backup.
- **Access.** Whoever can write to this Redis can turn the replay protection off. Use a password
  or ACL, and TLS outside a private network.

## Build and test

You need Node 24 (the tests are TypeScript files that Node runs directly) and Docker with Compose,
for the Redis of the tests.

```sh
npm ci
npm run lint    # Biome and the type check
npm run build   # dist/: ESM and CJS
npm test        # starts a Redis in Docker and removes it afterwards
```
