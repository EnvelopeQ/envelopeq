# Architecture decision records

One file per decision that is expensive to undo: a library choice, the wire format, a name
in the public API, platform support. Name: `NNNN-short-title.md`, numbered in order,
e.g. `0001-uniffi-for-ffi.md`.

Each record has five short sections: **Context**, **Decision**, **Alternatives**,
**Consequences** and **Compatibility** (effect on the wire format and the public API).
Both maintainers approve an ADR. A decision is changed by a new ADR that supersedes the old
one, not by editing it.
