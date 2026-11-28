# PRIOR-ART

All code in this repository is original. The probe corpus's methodology was
shaped by public security research; no upstream code was copied. What the
corpus draws on:

- **Introspection probing** — the public GraphQL security guidance (OWASP
  GraphQL testing cheat sheet and public researcher write-ups) on
  introspection discovery, alias- and GET-channel introspection variants,
  and lenient content-type acceptance; our contribution is the declarative
  probe set and the three-mode fixture pair, not the discovery of the
  class.
- **Field-suggestion schema recovery** — the method published by
  nikitastupin/clairvoyance (schema recovery from GraphQL validation error
  messages when introspection is disabled). This battery implements that
  *method* natively and bounded (a 43-word capped list, names reconstructed
  only from "Did you mean" error detail); no clairvoyance code is included.
  The optional `--with-clairvoyance` hook can cross-check with the real
  tool when it is installed; it is not required and skips cleanly.
- **Serving surfaces** — GraphiQL presence and GET-channel execution are
  standard reconnaissance checks from the same public guidance.
- **Fixture discipline** — the vulnerable/strict twin and canary-law
  pattern is this lane's own battery convention (see the sibling
  http-class-battery and ai-surface-battery repositories).

Authorized testing only. Every probe in this repository is proven against
local loopback fixtures before it is ever pointed at a real target, and the
tool refuses non-loopback targets without an explicit engagement flag.
