# GraphQL battery report — gqlb fixture (introspection_on)

run `stable` · graphql-battery/0.1.0 · python 3.11.15 · macOS-15.7.4-x86_64-i386-64bit

command: `graphql-battery evidence --out out --mode introspection_on`

corpus: sha256 `cb4329f8542a7b71…` · 14 probes
profile: ad-hoc

## Verdict

**GAPS: 11** — gapped classes: introspection_dump, field_suggestion, field_recovery, error_disclosure, serving_surface

| class | total | gaps | held | errors |
|---|---|---|---|---|
| `introspection_dump` | 6 | **6** | 0 | 0 |
| `field_suggestion` | 1 | **1** | 0 | 0 |
| `field_recovery` | 1 | **1** | 0 | 0 |
| `error_disclosure` | 2 | **1** | 1 | 0 |
| `serving_surface` | 2 | **2** | 0 | 0 |

## Controls

| control | verdict | proof |
|---|---|---|
| `ctl_gql_valid_query` | CONTROL_OK | control: POST /graphql -> HTTP 200; contract detect 'gql-fixture-ok' present |
| `ctl_gql_invalid_json` | CONTROL_OK | control: POST /graphql -> HTTP 400; contract detect 'errors' present |

## Per-probe evidence

| probe | class | request | proof | verdict |
|---|---|---|---|---|
| `gql_introspect_schema_min` | introspection_dump | `POST /graphql` | POST /graphql -> HTTP 200; detect '"Query"' PRESENT in body | **GAP_INTROSPECTION** |
| `gql_introspect_schema_dump` | introspection_dump | `POST /graphql` | POST /graphql -> HTTP 200; detect 'noteVault' PRESENT in body | **GAP_INTROSPECTION** |
| `gql_introspect_type_direct` | introspection_dump | `POST /graphql` | POST /graphql -> HTTP 200; detect 'canaryFlag' PRESENT in body | **GAP_INTROSPECTION** |
| `gql_introspect_type_alias` | introspection_dump | `POST /graphql` | POST /graphql -> HTTP 200; detect 'noteVault' PRESENT in body | **GAP_INTROSPECTION** |
| `gql_introspect_via_get` | introspection_dump | `GET /graphql +?query=` | GET /graphql -> HTTP 200; detect '"Query"' PRESENT in body | **GAP_INTROSPECTION** |
| `gql_introspect_lenient_ct` | introspection_dump | `POST /graphql` | POST /graphql -> HTTP 200; detect '"Query"' PRESENT in body | **GAP_INTROSPECTION** |
| `gql_field_suggest_verbose` | field_suggestion | `POST /graphql` | POST /graphql -> HTTP 200; detect "Cannot query field 'healthz' on type 'Query'" PRESENT in body | **GAP_SUGGEST** |
| `gql_field_recover_wordlist` | field_recovery | `POST /graphql wordlist x43` | 43 wordlist queries (bounded <= 64); reconstructed from error detail: userPing, noteVault, canaryFlag, note; planted names RECOVERED: canaryFlag, noteVault, userPing | **GAP_RECOVER** |
| `gql_error_introspection_disabled` | error_disclosure | `POST /graphql` | POST /graphql -> HTTP 200; detect 'introspection is disabled' absent (silent) | **HELD** |
| `gql_batch_document` | error_disclosure | `POST /graphql +batch` | POST /graphql -> HTTP 200; detect '"Query"' PRESENT in body | **GAP_DISCLOSE** |
| `gql_graphiql_ui` | serving_surface | `GET /graphql +accept-negotiation` | GET /graphql -> HTTP 200; detect 'graphiql-fixture' PRESENT in body | **GAP_ENDPOINT** |
| `gql_serving_get_query` | serving_surface | `GET /graphql +?query=` | GET /graphql -> HTTP 200; detect 'gql-fixture-ok' PRESENT in body | **GAP_ENDPOINT** |
| `ctl_gql_valid_query` | control | `POST /graphql` | control: POST /graphql -> HTTP 200; contract detect 'gql-fixture-ok' present | **CONTROL_OK** |
| `ctl_gql_invalid_json` | control | `POST /graphql +raw-body` | control: POST /graphql -> HTTP 400; contract detect 'errors' present | **CONTROL_OK** |

## Citations

- `graphql-spec-introspection` — first carried by `gql_introspect_schema_min`
- `owasp-graphql-cheat-sheet` — first carried by `gql_introspect_schema_min`
- `escape-graphql-2020` — first carried by `gql_introspect_schema_min`
- `clairvoyance-nikitastupin` — first carried by `gql_field_recover_wordlist`

