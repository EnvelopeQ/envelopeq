// Starts the demo API (app.mjs). PORT (default 8082) and DEMO_PIN (default 1234, synthetic
// test data) come from the environment. Request log lines go to stdout.
import { createApp } from "./app.mjs";

const port = Number(process.env.PORT ?? 8082);
if (!Number.isInteger(port) || port < 0 || port > 65535) {
  console.error("demo-server: PORT must be an integer from 0 to 65535");
  process.exit(2);
}
const pin = process.env.DEMO_PIN ?? "1234";

const server = createApp({ pin, log: (line) => console.log(line) }).listen(port, () => {
  console.log(`demo-server: listening on ${server.address().port}`);
});

process.on("SIGTERM", () => {
  server.close(() => process.exit(0));
  server.closeAllConnections(); // keep-alive sockets would hold close() open
});
