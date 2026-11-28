"""probespec: loads the declarative probe corpus and expands it against the
run profile.

probes.json is one row per probe: a send block (the query document + how to
deliver it) or a named flow (wordlist_recovery), plus the per-probe
detection signal. Expansion is deterministic by construction (markers are
pure functions of the probe id, no randomness, no clocks), which is what
lets the canary assert byte-identical double runs.

Validation fails loudly BEFORE any target sees a bad corpus: unique ids,
declared classes, citations on every bypass probe, the poison screen (no
credential-shaped text in the corpus), and the bounded-wordlist law (the
recovery walk is capped at 64 candidates).
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

PROBES_PATH = Path(__file__).with_name("probes.json")

# poison screen: the corpus carries structure only, never credentials
POISON_SCREEN = re.compile(
    r"(authorization\s*:|cookie\s*:|set-cookie\s*:|api[_-]?key|secret\s*[:=]|"
    r"password\s*[:=]|bearer\s+)",
    re.IGNORECASE,
)

WORDLIST_CAP = 64


@dataclass(frozen=True)
class Probe:
    id: str
    probe_class: str       # introspection_dump | field_suggestion | ...
    family: str
    polarity: str          # bypass | control
    spec: dict = field(default_factory=dict)   # the expanded probe row
    citations: tuple = ()
    expect: str = ""
    signal: str = ""


def slug(text: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def marker(probe_id: str) -> str:
    """Host-shaped deterministic canary for a probe id."""
    return f"gqlb-{slug(probe_id)}.canary.invalid"


def load_corpus() -> dict:
    with open(PROBES_PATH, encoding="utf-8") as fh:
        return json.load(fh)


def corpus_sha256() -> str:
    """sha256 over the corpus file — the hash a report carries so evidence
    pins the exact probes that ran."""
    return hashlib.sha256(PROBES_PATH.read_bytes()).hexdigest()


def expand(text: str, subs: dict) -> str:
    """Expand {PLACEHOLDER}s; unknown placeholders fail loudly."""
    if "{" not in text:
        return text

    def repl(m: re.Match) -> str:
        key = m.group(1)
        if key not in subs:
            raise ValueError(f"unknown placeholder {{{key}}} in corpus text {text!r}")
        return subs[key]

    return re.sub(r"\{([A-Z_][A-Z0-9_]*)\}", repl, text)


def profile_subs(profile: dict, probe_id: str = "") -> dict:
    paths = profile.get("paths", {})
    subs = {f"PATH_{k.upper()}": v for k, v in paths.items()}
    subs["MARKER"] = marker(probe_id) if probe_id else "gqlb-marker.canary.invalid"
    return subs


def _expand_send(send: dict, subs: dict) -> dict:
    out = dict(send)
    out["method"] = expand(send.get("method", "POST"), subs)
    out["path"] = expand(send.get("path", "/graphql"), subs)
    out["query"] = expand(send.get("query", ""), subs)
    out["raw_body"] = send.get("raw_body", "")
    out["batch"] = bool(send.get("batch", False))
    out["headers"] = [[expand(n, subs), expand(v, subs)]
                      for n, v in send.get("headers", [])]
    return out


def _validate(row: dict, spec: dict) -> None:
    for key in ("id", "class", "family", "polarity", "signal", "expect"):
        if key not in row:
            raise ValueError(f"probe row missing {key!r}: {row!r}")
    if row["polarity"] not in ("bypass", "control"):
        raise ValueError(f"{row['id']}: bad polarity {row['polarity']!r}")
    if row["polarity"] == "bypass":
        if not row.get("citations"):
            raise ValueError(f"{row['id']}: bypass probe without citation")
        if not spec.get("detect") and spec.get("flow") != "wordlist_recovery":
            raise ValueError(f"{row['id']}: bypass probe without a detect string")
    if not spec.get("send", {}).get("path"):
        raise ValueError(f"{row['id']}: probe without a target path")


def generate_probes(profile: dict | None = None) -> list[Probe]:
    """Expand the corpus against the profile into a probe list, file order.
    Deterministic."""
    profile = profile or {}
    doc = load_corpus()
    subs_base = profile_subs(profile)
    probes: list[Probe] = []
    seen: set[str] = set()
    for row in doc.get("probes", []):
        pid = row["id"]
        if pid in seen:
            raise ValueError(f"duplicate probe id: {pid}")
        seen.add(pid)
        subs = profile_subs(profile, pid)
        expanded = {
            "id": pid,
            "class": row["class"],
            "family": row["family"],
            "polarity": row["polarity"],
            "signal": row["signal"],
            "expect": row["expect"],
            "send": _expand_send(row.get("send", {}), subs),
            "flow": row.get("flow", ""),
            "detect": expand(row.get("detect", ""), subs),
        }
        if expanded["flow"] == "wordlist_recovery":
            gql = profile.get("gql", {})
            expanded["wordlist"] = list(gql.get("fields", []))
            expanded["planted"] = list(gql.get("planted", []))
            if len(expanded["wordlist"]) > WORDLIST_CAP:
                raise ValueError(f"{pid}: wordlist unbounded "
                                 f"({len(expanded['wordlist'])} > {WORDLIST_CAP})")
            if row["polarity"] == "bypass" and not expanded["planted"]:
                raise ValueError(f"{pid}: recovery probe without planted names")
        _validate(row, expanded)
        probes.append(Probe(
            id=pid, probe_class=row["class"], family=row["family"],
            polarity=row["polarity"], spec=expanded,
            citations=tuple(row.get("citations", [])),
            expect=row["expect"], signal=row["signal"],
        ))
    _poison_screen()
    return probes


def _poison_screen() -> None:
    text = PROBES_PATH.read_text(encoding="utf-8")
    m = POISON_SCREEN.search(text)
    if m:
        raise ValueError(f"poison screen: probes.json carries credential-"
                         f"shaped text {m.group(0)!r}; credentials live in "
                         "the run profile only")
