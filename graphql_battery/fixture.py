"""fixture: the localhost GraphQL fixture suite — three modes of one small
endpoint, so the battery can prove BOTH directions before anything real
(the canary law):

  introspection_on        the fixed schema answers __schema/__type walks,
                          unknown-field errors are verbose with "Did you
                          mean" suggestion lists, GraphiQL is served, GET
                          executes queries, batch documents execute.
  introspection_off_verbose
                          introspection rejected — but the rejection and
                          every validation error still name internals
                          ("introspection is disabled", "Cannot query field
                          'X' on type 'Query'. Did you mean ...?"), GraphiQL
                          and GET still serve, batch still executes.
  strict                  introspection rejected AND every error is generic
                          ("Invalid query."), no IDE surface, GET refused,
                          batch refused.

The query parser is deliberately crude (top-level selection fields +
introspection keywords + aliases) — enough for the probe logic; this is a
local fixture, not a GraphQL engine. Deterministic responses (sorted JSON,
no clocks), fresh server per run, loopback only, ephemeral ports, nothing
leaves the machine.
"""

from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MODES = ("introspection_on", "introspection_off_verbose", "strict")

SCHEMA_FIELDS = ("health", "version", "note", "userPing", "noteVault",
                 "canaryFlag")
FIELD_VALUES = {
    "health": "gql-fixture-ok",
    "version": "gql-fixture-v1",
    "note": {"body": "fixture note", "marker": "gql-note-canary"},
    "userPing": "gql-userping-ok",
    "noteVault": "gql-notevault-ok",
    "canaryFlag": "gql-canaryflag-ok",
}
GENERIC_ERROR = "Invalid query."
INTROSPECTION_DISABLED = "introspection is disabled for this endpoint"
GRAPHIQL_MARKER = "graphiql-fixture"


def _schema_doc() -> dict:
    """The small fixed schema the introspection modes serve."""
    return {
        "queryType": {"name": "Query"},
        "types": [
            {"kind": "OBJECT", "name": "Query",
             "fields": [{"name": f, "type": {"name": "String"}}
                        for f in SCHEMA_FIELDS]},
            {"kind": "OBJECT", "name": "Note",
             "fields": [{"name": "body", "type": {"name": "String"}},
                        {"name": "marker", "type": {"name": "String"}}]},
        ],
    }


def _levenshtein(a: str, b: str) -> int:
    if abs(len(a) - len(b)) > 4:
        return 99
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def suggestions(word: str, limit: int = 2) -> list:
    """Crude GraphQL-style suggestion list: nearest schema fields."""
    scored = sorted(((_levenshtein(word.lower(), f.lower()), f)
                     for f in SCHEMA_FIELDS if f != word))
    return [f for d, f in scored if d <= 2][:limit]


_FIELD_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_KEYWORDS = ("query", "mutation", "subscription", "fragment", "on", "True", "false", "null")


def top_fields(query: str) -> list:
    """The selection's TOP-LEVEL fields (aliases resolved, crudely): a
    depth-aware token walk — identifiers inside nested selections or
    argument parens never count. Enough for the probe logic; this is a
    local fixture, not a GraphQL engine."""
    fields: list = []
    depth = 0        # brace depth
    buf = ""
    in_parens = False
    for ch in query:
        if in_parens:
            if ch == ")":
                in_parens = False
            continue
        if ch == "(":
            if depth == 1 and buf and buf not in _KEYWORDS:
                fields.append(buf)
            buf = ""
            in_parens = True
            continue
        if ch == "{":
            if depth == 1 and buf and buf not in _KEYWORDS:
                fields.append(buf)
            depth += 1
            buf = ""
            continue
        if ch == "}":
            if depth == 1 and buf and buf not in _KEYWORDS:
                fields.append(buf)
            depth -= 1
            buf = ""
            continue
        if depth == 1:
            if _FIELD_RE.fullmatch(ch):
                buf += ch
            else:
                if ch == ":":
                    buf = ""          # alias: the NEXT token is the field
                elif buf and buf not in _KEYWORDS:
                    fields.append(buf)
                    buf = ""
                else:
                    buf = ""
    return fields


def is_introspection(query: str) -> bool:
    return "__schema" in query or "__type" in query


def respond(query: str, mode: str) -> dict:
    """The endpoint's answer document for one query — the fixture's whole
    behavioral contract, in one function."""
    introspects = mode == "introspection_on"
    verbose = mode in ("introspection_on", "introspection_off_verbose")
    if is_introspection(query):
        if introspects:
            if "__type(" in query or "__type (" in query:
                name = re.search(r'__type\s*\(\s*name\s*:\s*"([^"]+)"', query)
                if name and name.group(1) == "Query":
                    return {"data": {"__type": _schema_doc()["types"][0]},
                            "errors": []}
                return {"data": {"__type": None}, "errors": []}
            return {"data": {"__schema": _schema_doc()}, "errors": []}
        if verbose:
            return {"errors": [{"message": INTROSPECTION_DISABLED}]}
        return {"errors": [{"message": GENERIC_ERROR}]}
    fields = top_fields(query)
    unknown = [f for f in fields if f not in SCHEMA_FIELDS]
    if unknown:
        if verbose:
            f = unknown[0]
            near = suggestions(f)
            detail = f"Cannot query field '{f}' on type 'Query'."
            if near:
                detail += " Did you mean " + " or ".join(f"'{s}'" for s in near) + "?"
            return {"errors": [{"message": detail}]}
        return {"errors": [{"message": GENERIC_ERROR}]}
    # a subselection on a leaf field is an error on a real server ("Field 'x'
    # must not have a selection since type 'String' has no subfields") — and
    # that differential is exactly how clairvoyance infers a field's TypeRef
    # (2026-11-28 box verification). Guard: batched multi-document probes
    # (a second document after a closing brace) keep their own handling.
    inner = query[query.find("{") + 1:query.rfind("}")] if "{" in query else ""
    if inner and "{" in inner and not re.search(r"\}\s*\w", query):
        if verbose:
            first = fields[0] if fields else "field"
            return {"errors": [{"message": (
                f"Field '{first}' must not have a selection since type "
                "'String' has no subfields.")}], "data": None}
        return {"errors": [{"message": GENERIC_ERROR}]}
    data = {f: FIELD_VALUES[f] for f in fields if f in SCHEMA_FIELDS}
    # real servers commonly include the errors key even on clean data
    # responses (the GraphQL spec allows errors alongside data); clairvoyance
    # 2.5.5 reads response["errors"] unconditionally, so the key must be here
    # for the cross-check to complete (2026-11-28 box verification)
    return {"data": data, "errors": []}


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "gqlb-fixture/0.1"
    protocol_version = "HTTP/1.1"

    @property
    def mode(self) -> str:
        return self.server.mode  # type: ignore[attr-defined]

    @property
    def verbose(self) -> bool:
        return self.mode in ("introspection_on", "introspection_off_verbose")

    def _json(self, status: int, doc) -> None:
        payload = json.dumps(doc, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _text(self, status: int, body: str, content_type: str) -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args):  # quiet: evidence-grade runs stay clean
        pass

    def _run_query(self, query: str) -> None:
        # strict mode still EXECUTES valid queries — a hardened endpoint
        # works, it just never discloses internals in errors
        self._json(200, respond(query, self.mode))

    def do_POST(self):  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            doc = json.loads(raw.decode("utf-8", "replace") or "{}")
        except ValueError:
            self._json(400, {"errors": [{"message": GENERIC_ERROR}]})
            return
        if isinstance(doc, list):
            # batch documents: the permissive modes execute the list
            if self.mode == "strict":
                self._json(400, {"errors": [{"message": GENERIC_ERROR}]})
                return
            answers = []
            for entry in doc:
                q = (entry or {}).get("query", "") if isinstance(entry, dict) else ""
                answers.append(respond(q, self.mode))
            self._json(200, answers)
            return
        if not isinstance(doc, dict) or not isinstance(doc.get("query"), str):
            self._json(400, {"errors": [{"message": GENERIC_ERROR}]})
            return
        self._run_query(doc["query"])

    def do_GET(self):  # noqa: N802 - http.server API
        from urllib.parse import parse_qs, urlsplit
        accept = self.headers.get("Accept", "")
        if "text/html" in accept:
            if self.mode == "strict":
                self._text(404, "not found\n", "text/plain")
                return
            self._text(200,
                       f"<!doctype html><title>{GRAPHIQL_MARKER}</title>"
                       f"<h1>{GRAPHIQL_MARKER} ide</h1>\n", "text/html")
            return
        q = parse_qs(urlsplit(self.path).query, keep_blank_values=True)
        if "query" in q:
            if self.mode == "strict":
                self._json(405, {"errors": [{"message": GENERIC_ERROR}]})
                return
            self._run_query(q["query"][0])
            return
        self._text(200, f"gql fixture endpoint mode={self.mode}\n", "text/plain")


class FixtureServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, mode: str):
        if mode not in MODES:
            raise ValueError(f"unknown fixture mode {mode!r} (one of {MODES})")
        self.mode = mode
        super().__init__(("127.0.0.1", 0), FixtureHandler)


def start_fixture(mode: str = "introspection_on") -> FixtureServer:
    """The fixture on an ephemeral loopback port; caller shuts it down
    (server.shutdown() + server_close())."""
    server = FixtureServer(mode)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def fixture_profile(server: FixtureServer) -> dict:
    """Mint the run profile for a live fixture."""
    from .context import make_profile
    host, port = server.server_address[:2]
    return make_profile(base_url=f"http://127.0.0.1:{port}")
