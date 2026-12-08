# Architecture decision records

One file per decision that is expensive to undo: a library choice, the wire format, a name
in the public API, platform support. Name: `NNNN-short-title.md`, numbered in order,
e.g. `0001-uniffi-for-ffi.md`.

Each record has four short sections: **Context**, **Decision**, **Alternatives** and
**Consequences**. Both maintainers approve an ADR. A decision is changed by a new ADR
that supersedes the old one, not by editing it.
The Status line, and a clarification that changes no decision, may be edited in a docs PR
approved by the other maintainer.
