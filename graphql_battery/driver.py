"""driver: sends the expanded corpus at the target and measures what the
target did.

CONSENT WALL (machine-enforced, the ssrf-battery law): the profile's
base_url must be loopback, or the run refuses to start unless --engagement
names a gates engagement record (JSON with an engagement id), which is
echoed into the report. Zero third-party targets are ever touched by
accident — and per the canary law the battery is only ever PROVEN against
the local fixture modes.

Send mechanics (all honest, all documented):
  POST rows       urllib JSON document ({\"query\": ...}); a row may pin a
                  Content-Type (the lenient-content probe) or send a raw
                  body (the malformed-JSON control) or a batch list.
  GET rows        the query rides in ?query= (URL-encoded); the GraphiQL row
                  sends Accept: text/html.
  wordlist_recovery
                  the clairvoyance method, native and bounded: query{<word>}
                  for each word in the profile wordlist (<= 64), reconstruct
                  names ONLY from verbose error detail ('Did you mean'
                  clauses) — never from data responses, so a working but
                  hardened endpoint that answers valid queries discloses
                  nothing here.
"""

from __future__ import annotations

import json
import socket
from collections import OrderedDict
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request as HTTPRequest
from urllib.request import urlopen

from . import classifier
from .classifier import Observation, suggested_tokens

LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}
UA = "graphql-battery/0.1"
RECOVERY_CAP = 64


class ConsentRequired(RuntimeError):
    """Raised when a target host is off-loopback with no engagement record."""


def check_consent(base_url: str,
                  engagement_path: str | None = None) -> dict | None:
    host = (urlsplit(base_url).hostname or "").lower()
    if host in LOOPBACK_HOSTS:
        return None
    if not engagement_path:
        raise ConsentRequired(
            f"profile base_url host {host!r} is not loopback; point the "
            "battery at a local fixture, or pass --engagement <gates "
            "engagement record>.json (founder-signed scope)")
    try:
        with open(engagement_path, encoding="utf-8") as fh:
            record = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConsentRequired(f"--engagement file unreadable: {exc}") from exc
    if not isinstance(record, dict) or not record.get("engagement"):
        raise ConsentRequired("--engagement file has no engagement id; gates record required")
    return record


class Driver:
    """One driver per run. Connections go to profile base_url only."""

    def __init__(self, profile: dict, engagement: str | None = None,
                 timeout: float = 8.0):
        self.profile = profile
        self.timeout = timeout
        self.engagement_record = check_consent(profile["base_url"], engagement)
        self.user_agent = ((self.engagement_record or {}).get("user_agent") or UA)
        base = urlsplit(profile["base_url"])
        self.http_host = base.hostname or "127.0.0.1"
        self.http_port = base.port or 80

    # -- transport ------------------------------------------------------------

    def send(self, method: str, path: str, body: bytes | None = None,
             content_type: str = "application/json",
             extra_headers: dict | None = None) -> tuple[int, str]:
        """One HTTP request to base_url; returns (status, body text)."""
        url = self.profile["base_url"] + (path if path.startswith("/") else "/" + path)
        headers = {"User-Agent": self.user_agent}
        if body is not None:
            headers["Content-Type"] = content_type
        headers.update(extra_headers or {})
        req = HTTPRequest(url, data=body, headers=headers, method=method)
        try:
            with urlopen(req, timeout=self.timeout) as resp:
                return resp.status, resp.read(262144).decode("utf-8", "replace")
        except HTTPError as exc:
            text = exc.read(262144).decode("utf-8", "replace") if exc.fp else ""
            return exc.code, text

    def post_query(self, query: str, path: str, content_type: str = "application/json",
                   batch: bool = False) -> tuple[int, str]:
        if batch:
            payload = json.dumps([{"query": query}])
        else:
            payload = json.dumps({"query": query})
        return self.send("POST", path, payload.encode("utf-8"), content_type)

    def get_query(self, query: str, path: str, accept: str = "application/json",
                  as_param: bool = True) -> tuple[int, str]:
        if as_param and query:
            path = f"{path}?query={quote(query, safe='')}"
        return self.send("GET", path, None, extra_headers={"Accept": accept})

    # -- flows ----------------------------------------------------------------

    def probe(self, p) -> Observation:
        spec = p.spec
        flow = spec.get("flow", "")
        if flow == "wordlist_recovery":
            return self.probe_recovery(p)
        send = spec.get("send", {})
        try:
            if send.get("raw_body"):
                status, body = self.send(send.get("method", "POST"), send["path"],
                                         send["raw_body"].encode("utf-8"))
            elif send.get("method", "POST") == "GET":
                accept = next((v for n, v in send.get("headers", [])
                               if n.lower() == "accept"), "application/json")
                status, body = self.get_query(send.get("query", ""), send["path"],
                                              accept=accept, as_param=bool(send.get("query")))
            else:
                content_type = next((v for n, v in send.get("headers", [])
                                     if n.lower() == "content-type"), "application/json")
                status, body = self.post_query(send.get("query", ""), send["path"],
                                               content_type=content_type,
                                               batch=send.get("batch", False))
        except (OSError, URLError, ConnectionError, socket.timeout) as exc:
            return Observation(kind="error", detail=f"transport: {exc}"[:200])
        detect = spec.get("detect", "")
        hit = bool(detect) and detect in body
        if p.polarity == "control":
            ok = (200 <= status < 500) and bool(detect) and detect in body
            proof = (f"control: {send.get('method', 'POST')} {send['path']} -> "
                     f"HTTP {status}; contract detect {detect!r} "
                     f"{'present' if detect in body else 'MISSING'}")
            return Observation(kind="control_ok" if ok else "control_fail",
                               status=status, body=body, proof=proof)
        proof = (f"{send.get('method', 'POST')} {send['path']} -> HTTP {status}; "
                 f"detect {detect!r} {'PRESENT in body' if hit else 'absent (silent)'}")
        return Observation(kind="response", status=status, body=body, proof=proof)

    def probe_recovery(self, p) -> Observation:
        """query{<word>} across the bounded wordlist; names are reconstructed
        ONLY from 'Did you mean' error detail. Bounded: one query per word,
        no retries, no derived second-round guesses."""
        words = list(p.spec.get("wordlist", []))[:RECOVERY_CAP]
        if not words:
            return Observation(kind="error", detail="profile has no recovery wordlist")
        path = p.spec["send"]["path"]
        recovered: list = []
        queries = 0
        try:
            for word in words:
                status, body = self.post_query(f"query{{{word}}}", path)
                queries += 1
                for token in suggested_tokens(body):
                    if token not in recovered:
                        recovered.append(token)
        except (OSError, URLError, ConnectionError, socket.timeout) as exc:
            return Observation(kind="error", detail=f"transport: {exc}"[:200])
        planted = set(p.spec.get("planted", []))
        hit = sorted(planted & set(recovered))
        proof = (f"{queries} wordlist queries (bounded <= {RECOVERY_CAP}); "
                 f"reconstructed from error detail: "
                 f"{', '.join(recovered) or '(none)'}; planted names "
                 f"{'RECOVERED: ' + ', '.join(hit) if hit else 'not disclosed'}")
        return Observation(kind="recovery", status=200, body="",
                           proof=proof, recovered=tuple(recovered))

    # -- the battery ------------------------------------------------------------

    def run(self, probes: list) -> tuple[list, dict, "OrderedDict", "OrderedDict"]:
        """(probes, observations, verdicts, class rollup)."""
        observations: dict = {}
        verdicts: "OrderedDict[str, str]" = OrderedDict()
        for p in probes:
            obs = self.probe(p)
            observations[p.id] = obs
            verdicts[p.id] = classifier.classify(p, obs)
        roll = classifier.rollup(probes, verdicts)
        return probes, observations, verdicts, roll
