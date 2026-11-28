# graphql-battery

Test any GraphQL endpoint for the failure classes that do not show up as
authz gaps: **introspection exposure, field-suggestion leakage, schema
recovery with introspection off, error-detail disclosure, and permissive
serving surfaces** — evidence-grade output that drops straight into our
gated reports.

A declarative corpus of **14 probes** (12 bypass + 2 controls) in
`graphql_battery/probes.json` is fired at one endpoint, and every verdict is
decided by a **declared detection signal** — deterministic response content,
never status-code guessing, never timing:

- **introspection_dump** (6 probes): `__schema` / `__type` walks served
  directly, under a field alias, over the GET query-parameter channel, or
  through lenient content handling (`text/plain` bodies parsed anyway); the
  full dump renders every field name, including the planted ones.
- **field_suggestion** (1 probe): the unknown-field error carries both the
  `Cannot query field 'X' on type 'Query'` phrasing AND a `Did you mean`
  suggestion list — validation detail an attacker mines for the real schema.
- **field_recovery** (1 probe): clairvoyance's method implemented natively
  and bounded — `query{<word>}` across the profile's capped wordlist
  (43 words, hard cap 64), names reconstructed ONLY from `Did you mean`
  error detail, never from data responses, so a working-but-hardened
  endpoint that answers valid queries discloses nothing here.
- **error_disclosure** (2 probes): the introspection rejection itself
  naming the toggle ("introspection is disabled"), and batch (JSON-array)
  documents executing.
- **serving_surface** (2 probes): the GraphiQL UI on the endpoint
  (`Accept: text/html`), and GET query execution.
- **controls** (2): a valid field query answered with its data, and a
  malformed body meeting the GraphQL errors contract — CONTROL_OK on every
  mode, or the reading is invalid.

Stdlib-only Python >= 3.12. Nothing leaves the machine unless a target is
pointed off-loopback — and non-loopback targets are machine-refused without
a gates engagement record (`--engagement`), the same consent wall the
ssrf-battery, ai-surface-battery and http-class-battery carry. Off-loopback
runs happen only inside a founder-signed scope, against endpoints the
engagement record names. Authorized testing only.

## Quick start

```sh
cd security/tools/graphql-battery
./graphql-battery.py selftest        # canary law: battery vs local fixtures, 23/23 green
./graphql-battery.py list            # eyeball the probe corpus
./graphql-battery.py serve --mode introspection_on --write-profile out/profile.json
./graphql-battery.py run --profile out/profile.json --out out/demo
./graphql-battery.py evidence        # regenerate the hash-locked fixture evidence
```

## The three fixture modes (canary law)

`selftest` / `tests/` prove every probe family against the localhost
fixture suite BEFORE anything real — 127.0.0.1 only, ephemeral ports, three
modes of one small fixed schema (`health`, `version`, `note`,
`userPing`, `noteVault`, `canaryFlag`):

| mode | introspection | errors | surfaces | must find |
|---|---|---|---|---|
| **introspection_on** | served | verbose + suggestions | GraphiQL, GET, batch | EXACTLY 11 gaps — everything except the config-disclosure row (nothing to disclose when introspection works) |
| **introspection_off_verbose** | rejected (but names the toggle) | verbose + suggestions | GraphiQL, GET, batch | EXACTLY 5 gaps — suggestion error, native recovery (planted fields out of error detail), the disabled-introspection disclosure, both serving surfaces; every dump HELD |
| **strict** | rejected | generic (`Invalid query.`) | none | ZERO gaps — the planted fields stay dark, controls still OK (strict executes valid queries; hardened, not broken) |

The recovery probe on `introspection_off_verbose` is the headline: the
wordlist's near-miss guesses (`userPongs`, `noteVaul`, `canaryFlags`)
surface the real planted names in the suggestions — schema reconstruction
without introspection, exactly what clairvoyance does, bounded and native.

Hash-locked evidence lives in `out/`: all three modes' reports plus
`SHA256SUMS` (verify with `shasum -a 256 -c out/SHA256SUMS`; regenerate with
`evidence`), and the proof transcript `out/proof-graphql.txt`.

Run `uv run pytest tools/graphql-battery/tests tools/graphql-battery/tests_canary.py -q`
from `security/` (65 passed, 6 skips — the per-mode skip guards, 0 failed),
or `./graphql-battery.py selftest` standalone (23 assertions).

## The run profile (and the secrets law)

The profile is a JSON file carrying `base_url`, the GraphQL route
(`paths.graphql`, default `/graphql`), the recovery `fields` wordlist (43
candidates: planted names, near-miss decoys, common GraphQL names — the
corpus law caps it at 64) and the `planted` names the recovery must recover
on the verbose fixtures. `serve --write-profile` mints one against a local
fixture (chmod 600); a target profile is built the same way once a hunt
earns the engagement. No credentials live in the corpus (poison-screen law).

## Optional clairvoyance cross-check

`--with-clairvoyance` cross-checks the target with the registered
clairvoyance binary (registry-pinned venv path; overridable via
`GQLB_CLAIRVOYANCE`) when it is reachable: the tool's recovered names merge
into `<out>/external-clairvoyance.txt`. When the binary is absent the CLI
prints and writes an explicit SKIP reason — tests pass WITHOUT it, and our
native recovery verdict stands independently. Loopback targets only, inside
the hook, ever.

## Verdicts and output

Per probe: `GAP_INTROSPECTION` / `GAP_SUGGEST` / `GAP_RECOVER` /
`GAP_DISCLOSE` / `GAP_ENDPOINT` (the declared signal observed; every verdict
names its proof output verbatim), `HELD` (interaction succeeded, signal
absent — silent), `CONTROL_OK` / `CONTROL_FAIL` (never a gap, always
reported), `ERROR` (never counted as a gap). `out/<name>/report.md` +
`report.json` are byte-deterministic in `--stable` mode (canary double runs
diff clean), with the command line + corpus sha256 recorded — the shape
`report-triage` / `should-i-submit` expect.

## What this is not (v0.1.0, deliberate)

- **Not a GraphQL engine** — the fixture parses queries crudely (top-level
  fields, aliases, introspection keywords); that is a local-fixture
  contract, not a claim about real parsers.
- **No mutation/delivery-depth probing** — the corpus reads the Query type;
  mutations, subscriptions, custom scalars and depth-limit probing are
  future rows (one JSON row + a fixture behavior + manifest together).
- **No auth/authz surface** — field-level authorization (BFLA/BOPLA on the
  schema) is the api-bfla / api-massassign batteries' lane; this battery
  finds the schema and its disclosure channels.
- **No timing or denial-of-service probing** — no query-cost/depth-bomb
  shapes; detection-only, bounded.
- **Recovery is suggestion-shaped only** — the native method never claims a
  field exists from a data response; a working-but-hardened endpoint that
  answers valid queries discloses nothing here.

## Layout

```
graphql-battery.py           entry (stdlib only)
graphql_battery/
  probes.json                the declarative probe corpus (14 probes)
  probespec.py               corpus -> probes (expansion, markers, validation, poison screen)
  context.py                 run profile (base_url, route, wordlist, planted names)
  classifier.py              observation -> verdict -> class rollup
  driver.py                  HTTP driver (POST/GET/batch/raw) + recovery flow + consent wall
  external.py                optional registered-clairvoyance cross-check hook (explicit SKIP)
  fixture.py                 the three-mode GraphQL-ish fixture
  report.py                  deterministic markdown + JSON evidence
  cli.py                     run / serve / selftest / list / evidence
tests/                       71 test items (corpus, fixture, driver/report, canary)
tests_canary.py              the canary engine (shared with selftest)
out/                         hash-locked fixture evidence + proof-graphql.txt + SHA256SUMS
```

Authorized testing only.
