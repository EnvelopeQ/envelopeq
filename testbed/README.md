# testbed

End-to-end environment: test servers in every server language, client apps (Android, iOS,
Flutter, web, CLI), and a gateway that logs full request and response bodies. Every E2E
test sends a canary string and fails if it appears anywhere outside the server controller.

Nothing in the repository depends on code here.

## Exception: the gateway logs bodies

Logging full bodies breaks the project rule against logging plaintext, on purpose: it is how
the canary check proves an intermediary sees only envelopes. The exception is limited:

- It applies only to the testbed gateway, never to bindings, integrations or examples.
- Gateway logs stay in the local or CI run and are never uploaded as CI artifacts or shipped
  to external logging.
- The testbed uses only synthetic data and test keys; nothing resembles production credentials.
