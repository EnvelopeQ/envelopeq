# 0004 - Threat model scope

Status: proposed (accepted when both maintainers approve the PR that adds it)
Issue: #10 (T1.4). Spec: `spec/04-threat-model.md`. Builds on ADR 0001, 0002 and 0003, and
changes none of them.

## Context

ADRs 0001 to 0003 each name the threats they address, but the project has no single
statement of what it protects, from whom, and where its protection ends. Without one,
reviews cannot tell a missing countermeasure from a deliberate gap, and T1.5 (#11) cannot
tell which negative vectors are needed. Issue #10 is done when every threat has a
countermeasure or is explicitly out of scope.

Questions:

- D1: where the threat model lives and how it stays current;
- D2: the strongest attacker in scope;
- D3: what is trusted;
- D4: HTTP metadata;
- D5: availability.

## Decision

**D1 - A spec chapter, updated with every spec change.**
The threat model is `spec/04-threat-model.md`, under the same review rules as the other
chapters. It has one table row per threat, with the countermeasure, the spec section and
the negative vectors. A spec PR that adds, removes or weakens a countermeasure updates the
table.

**D2 - The strongest attacker is a TLS-terminating intermediary, plus a future quantum
computer.**
The intermediary can read, change, drop, delay, copy and inject any HTTP message. The
quantum attacker records traffic today and decrypts it later. Every format decision is
checked against both.

**D3 - The client device, the server, the signer keys and the system clocks are trusted.**
A compromised device, server or signer key is out of scope. EnvelopeQ limits the damage
where the format allows it:
- hardware keystores for device keys;
- short manifest lifetimes;
- signer rotation by app update.

**D4 - Metadata is visible.**
Method, target, headers, status, sizes, timing and IP addresses are visible to the
intermediary. The method, target and content type are protected against change, not
against reading. Other headers are not protected at all. Applications must not put secrets
in the target; header secrets such as bearer tokens rely on TLS.

**D5 - Availability is out of scope, but EnvelopeQ must not make it worse without limit.**
EnvelopeQ fails closed. Where its own state could be flooded (the replay cache), the spec
recommends quotas per partition (each device, and unsigned requests), so that one attacker
fills only its own share.

## Alternatives

**D1**
- *`docs/threat-model.md`, outside the spec.* Easier to edit, but it could drift from the
  spec without both owners noticing. Rejected; the spec chapter has CODEOWNERS on it.
- *Threats only in each ADR.* No single list to review against, and no view across
  chapters. Rejected.

**D2**
- *Network attacker only, TLS trusted.* Simpler, but then EnvelopeQ would add little over
  TLS. Rejected; the product exists for the intermediary case.

**D3**
- *Defend against a rooted device.* Needs attestation (Play Integrity, App Attest) and
  server-side policy per platform. Deferred to a later ADR.

**D4**
- *Hide the target and the content type (Oblivious HTTP style).* Needs a relay and a
  different deployment model. Rejected for v1.

**D5**
- *No limits on the replay cache.* One client could deny service to all. Rejected.

## Consequences

- The security checklist and `/envelopeq-review` check changes against the table in
  chapter 4.
- T1.5 (#11) uses the `Vectors` column as its list of negative vectors.
- The out-of-scope list (O1-O11), the accepted risks (R1-R11) and the open gaps (G1-G3)
  are public. Integrators
  and auditors read them before relying on EnvelopeQ.
- Applications are told not to put secrets in URLs, and that headers depend on TLS (4.5).
- The open gaps G1-G3 each need a follow-up spec change.

## Compatibility

Documentation only. No wire format, error code or behaviour changes.
