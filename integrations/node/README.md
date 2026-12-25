# EnvelopeQ server integrations for Node.js

Express and Fastify middleware and a Redis replay cache (T3.5, #27). Work in progress: the replay
cache and the Express middleware are here, the Fastify plugin is not. `EnvelopeServer` of the Node
binding takes the replay cache as `replayGuard`. **The middleware cannot be used yet:** it is not
wired to the binding, whose API has a slightly different shape, and only the tests fill that place,
with a fake. The package is not published to npm; `private: true` stays until the release pipeline
exists.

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

## Express middleware

`envelopeq(server, options)` from `@envelopeq/server/express` is for Express 5. It opens the request
envelope, gives the application the plain request, and seals whatever the application answers,
errors included.

- **Mount it before everything that reads the body.** It sets `req.body` itself: the parsed value
  for `application/json`, otherwise a `Buffer`. Parsers mounted later do nothing.
- **Plain requests are refused** with E101, GET and HEAD included. Mount routes that take them
  outside the middleware.
- `req.envelopeq.deviceId` is the verified device ID, absent for an unsigned request. All other
  request headers are passed on, but they are not authenticated (spec 4.5). Some are removed from
  `req.headers`, but not from `req.rawHeaders` and `req.headersDistinct`: `Range` and the `If-*`
  conditional headers, because an attacker could use them to test guesses of a response, and
  `X-HTTP-Method-Override`, `X-HTTP-Method` and `X-Method-Override`, which could change the method.
  `req.trailers` is not authenticated either, and nothing is removed from it.
- **The target must be the one the client sent.** If a gateway changes the path, give a `target`
  function that rebuilds it, otherwise the open fails. Compute it from `req.originalUrl`, for example
  by adding a fixed prefix, and never from a header such as `X-Original-URI`. Whoever sets that
  header could send an envelope sealed for one route to another.
- An internal error of the open, or an error thrown by `target`, goes to the error handlers as a
  fixed 500 without the original message and stack, because that response is not sealed.
- **Error handlers must answer or pass the error on.** One that calls `next()` without the error lets
  the routes run with a request that was not opened, and their answer is sent in plaintext.
  `req.envelopeq` is only set after a successful open.
- The response is collected and sent in one piece, so streaming does not work. A body over
  `maxResponseSize` (16 MiB by default) becomes a sealed 500 with an empty body.
- 204 and 205 become 200 with an empty body, and 304 becomes 500, because a response envelope needs
  a body. 1xx responses are not sent.
- **Mount `compression` outside, or not at all.** Outside, it leaves the envelope alone. Inside, the
  response becomes an empty 500, because the size of a compressed body can reveal secrets in it.
- `ETag`, digests and other headers that describe the plaintext are removed, and the reason phrase
  is always the standard one. Every other response header is sent as it is and is readable on the
  way: do not put secrets in it.

## Build and test

You need Node 24 (the tests are TypeScript files that Node runs directly) and Docker with Compose,
for the Redis of the tests.

```sh
npm ci
npm run lint    # Biome and the type check
npm run build   # dist/: ESM and CJS
npm test        # starts a Redis in Docker and removes it afterwards
```
