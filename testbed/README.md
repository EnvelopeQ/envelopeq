# testbed

End-to-end environment: test servers in every server language, client apps (Android, iOS,
Flutter, web, CLI), and a gateway that logs full request and response bodies. Every E2E
test sends a canary string and fails if it appears anywhere outside the server controller.

Nothing in the repository depends on code here.
