# BUILD-NOTES — graphql-battery tool-build session

2026-11-28. Session order: close the empty `graphql` catalog row with a
check harness around the class-standard method, modeled on the
http-class-battery / ai-surface-battery conventions (declarative corpus,
canary law, consent wall, evidence-grade output, optional external-tool
hook). Full-access discipline; no founder-word gates crossed: nothing sent,
filed, or published; no target outside 127.0.0.1; no downloads; push left
to Matt per repo law.

## What was built

`security/tools/graphql-battery/` (stdlib-only, Python >= 3.12), sibling of
the http-class and ai-surface batteries:

- Declarative corpus `probes.json`: 14 probes = 12 bypass + 2 controls,
  across five classes (introspection_dump 6, field_suggestion 1,
  field_recovery 1, error_disclosure 2, serving_surface 2, control 2).
  Every bypass probe declares its detection signal (`signal`) and the exact
  `detect` substring (or, for recovery, the planted-name contract).
  Poison screen enforced at load.
- `fixture.py`: three modes of one small fixed schema —
  `introspection_on` (serves `__schema`/`__type`, verbose errors with
  suggestions, GraphiQL, GET execution, batch execution),
  `introspection_off_verbose` (introspection rejected but the toggle is
  NAMED, errors still verbose, surfaces still open), `strict` (generic
  `Invalid query.` everywhere, no surfaces — but valid queries still
  EXECUTE: hardened, not broken). Crude depth-aware query parser
  (top-level fields, aliases, introspection keywords) — a fixture
  contract, not a GraphQL engine, and the README says so.
- `driver.py`: urllib POST/GET flows (query documents, batch lists, raw
  bodies, content-type pins), the consent wall over base_url, and the
  bounded native recovery flow: `query{<word>}` across the capped wordlist,
  names reconstructed ONLY from 'Did you mean' clauses.
- `external.py` + `--with-clairvoyance`: the OPTIONAL registered-tool
  cross-check (registry venv path, overridable via GQLB_CLAIRVOYANCE).
  Absent binary -> explicit SKIP line in `<out>/external-clairvoyance.txt`;
  off-loopback targets refused inside the hook. Tests pass WITHOUT the
  tool (fake-tool merge test + refusal test + skip test).
- `cli.py`: run / serve / selftest / list / evidence; `evidence` writes all
  three modes' stable reports + SHA256SUMS.

## Bugs caught by the discipline (worth keeping)

- **The first strict design broke the controls**: `_run_query` returned
  `Invalid query.` for VALID queries too — the valid-query control could
  never be CONTROL_OK on strict, and worse, the natural "fix" (confirm
  fields from data responses) would have made recovery fire on STRICT.
  The real design fell out of the law: strict still executes valid queries
  (hardened endpoints work; they just don't disclose), so recovery must be
  suggestion-shaped only — which is exactly what the brief called for
  ("reconstruct queryable field names from the error detail").
- **The first crude parser collected nested fields** — `{note{body}}`
  yielded `["note", "body"]` and the alias introspection row would have
  errored on `fields`. Rewrote it depth-aware (braces + parens + aliases);
  the parser unit test pins the shapes.
- **Bounded-law double enforcement**: context.validate_profile caps the
  wordlist at 64 AND probespec re-checks at expansion (a hand-built profile
  that skips context cannot smuggle an unbounded walk).
- **A "confirm from data" recovery criterion would have been a false
  positive machine** on any live endpoint — the canary caught it before it
  shipped because strict must produce ZERO findings.

## Results

- selftest 23/23 assertions; pytest
  `tools/graphql-battery/tests tools/graphql-battery/tests_canary.py -q`
  from `security/`: 65 passed + 6 skips (per-mode skip guards) + 0 failed.
- Canary law, met: introspection_on -> EXACTLY 11 gaps + 2/2 controls OK +
  zero errors; introspection_off_verbose -> EXACTLY 5 gaps (recovery
  reconstructs userPing/noteVault/canaryFlag from error detail) + 2/2
  controls OK + zero errors; strict -> ZERO gaps + 2/2 controls OK + zero
  errors; determinism byte-identical stable double builds on all three
  modes; consent wall tested both ways.
- Evidence committed at `out/`: three modes' reports + proof-graphql.txt +
  SHA256SUMS (`find out -type f ! -name SHA256SUMS | xargs shasum -a 256 >
  out/SHA256SUMS`; verify `shasum -a 256 -c out/SHA256SUMS`).
- Catalog rows NOT edited (the engine owns them); the desk applies
  `graphql -> ours: [graphql_battery]` when it next runs.

## Honest limits (also in README)

- Not a GraphQL engine: crude fixture parser; no claims about real parsers'
  edge behavior.
- Query reads only: no mutations/subscriptions, no depth-limit or
  query-cost probing (detection-only law), no authz surface (that is
  api-bfla's lane).
- Recovery is suggestion-shaped: a working-but-hardened endpoint that
  answers valid queries discloses nothing here — an honest boundary, not a
  claim that recovery is impossible against such endpoints by other means.
- The clairvoyance hook was NOT exercised against the real binary on this
  box (the registered venv lives at a /home/nodejam path that does not
  exist here); its behavior is pinned by fake-tool tests. UNREAD/UNRUN by
  design of this box; the registry path is honored for the box that has it.

## Next lanes

1. Desk review, then the catalog row points `ours` at
   `security/tools/graphql-battery` when the engine next runs.
2. First engaged use: any GraphQL-bearing program under a gates engagement
   record, fixture-first discipline as always.
3. Corpus additions land with fixture behavior + manifests + canary
   together — a probe without all modes proving it is not done.

Authorized testing only.
