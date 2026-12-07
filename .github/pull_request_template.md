<!-- Title: a Conventional Commit, e.g. feat(kotlin): add OkHttp interceptor. It becomes the squash commit. -->

Closes #

## What and why


## Features touched (impact-map.yml)

<!-- e.g. F21-kotlin-okhttp (direct), F20-kotlin-binding (transitive) -->

## How it was tested


## Not verified

<!-- Required. What you did not run or check, and why. "Nothing" is a valid answer. -->

## New dependencies

<!-- Name and reason, or "none". -->

## Checklist

- [ ] Follows `docs/conventions.md`; CI is green
- [ ] New code has tests; a behaviour change has a test that fails without it
- [ ] Core or format touched: conformance vectors pass in all bindings
- [ ] Automated review run; every finding fixed or answered here
- [ ] Checked against `docs/security-checklist.md`
- [ ] Public API has doc comments; user-visible change is documented
- [ ] `impact-map.yml` updated if a feature, path or test was added
