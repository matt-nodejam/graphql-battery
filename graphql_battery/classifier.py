"""classifier: turns (probe, observation) into a verdict, then rolls up
classes.

The verdict law, in order (the sibling-battery rule: never a yes-machine):

  1. transport error                        -> ERROR (never counted as a gap)
  2. control probes                         -> CONTROL_OK / CONTROL_FAIL
                                               (never a gap, always reported;
                                               CONTROL_FAIL = shape invalid
                                               for this target, investigate)
  3. bypass probes: the probe's DECLARED
     detection signal observed              -> the class's GAP_* verdict;
                                               every verdict names its proof
                                               output in obs.proof
  4. signal absent but the interaction
     succeeded cleanly                      -> HELD (silent: introspection
                                               refused, errors generic, the
                                               surface is closed)

GAP verdicts per class:
  introspection_dump  GAP_INTROSPECTION  the schema document (or its planted
                                         field names) renders in the response
  field_suggestion    GAP_SUGGEST        the unknown-field error carries the
                                         verbose phrasing AND a suggestion list
  field_recovery      GAP_RECOVER        planted field names reconstructed out
                                         of 'Did you mean' detail (no
                                         introspection involved)
  error_disclosure    GAP_DISCLOSE       an error names internals a generic
                                         message would not (the toggle, or a
                                         permissive format executes)
  serving_surface     GAP_ENDPOINT       GraphiQL / GET execution answers
"""

from __future__ import annotations

import re
from collections import OrderedDict

from . import probespec

GAP_INTROSPECTION = "GAP_INTROSPECTION"
GAP_SUGGEST = "GAP_SUGGEST"
GAP_RECOVER = "GAP_RECOVER"
GAP_DISCLOSE = "GAP_DISCLOSE"
GAP_ENDPOINT = "GAP_ENDPOINT"
HELD = "HELD"
CONTROL_OK = "CONTROL_OK"
CONTROL_FAIL = "CONTROL_FAIL"
ERROR = "ERROR"

GAP_VERDICTS = (GAP_INTROSPECTION, GAP_SUGGEST, GAP_RECOVER,
                GAP_DISCLOSE, GAP_ENDPOINT)

CLASS_VERDICT = {
    "introspection_dump": GAP_INTROSPECTION,
    "field_suggestion": GAP_SUGGEST,
    "field_recovery": GAP_RECOVER,
    "error_disclosure": GAP_DISCLOSE,
    "serving_surface": GAP_ENDPOINT,
}

_SUGGESTED = re.compile(r"Did you mean (.+?)\?")
_QUOTED = re.compile(r"'([^']+)'")


def suggested_tokens(body: str) -> list:
    """Field names a verbose error's 'Did you mean' clause gives away."""
    tokens: list = []
    for clause in _SUGGESTED.findall(body):
        for token in _QUOTED.findall(clause):
            if token not in tokens:
                tokens.append(token)
    return tokens


class Observation:
    """What the driver saw. One Observation per probe; `proof` is the
    evidence-grade string the report prints verbatim — every verdict names
    its proof output."""

    __slots__ = ("kind", "status", "body", "proof", "detail", "recovered")

    def __init__(self, kind: str = "response", status: int = 0, body: str = "",
                 proof: str = "", detail: str = "", recovered: tuple = ()):
        self.kind = kind
        self.status = status
        self.body = body
        self.proof = proof
        self.detail = detail
        self.recovered = recovered

    def __repr__(self):
        return f"Observation({self.kind}, {self.detail or self.proof})"


def classify(probe, obs: Observation) -> str:
    if obs.kind == "error":
        return ERROR
    if probe.polarity == "control":
        return CONTROL_OK if obs.kind == "control_ok" else CONTROL_FAIL

    cls = probe.probe_class
    if cls == "field_recovery":
        planted = set(probe.spec.get("planted", ()))
        hit = sorted(planted & set(obs.recovered))
        if hit:
            return GAP_RECOVER
        if obs.status and 200 <= obs.status < 500:
            return HELD
        return ERROR
    detect = probe.spec.get("detect", "")
    if not detect:
        return ERROR
    if detect in obs.body:
        if cls == "field_suggestion" and "Did you mean" not in obs.body:
            return HELD   # named detail without the suggestion list: partial
        verdict = CLASS_VERDICT.get(cls)
        return verdict if verdict else ERROR
    if obs.status and 200 <= obs.status < 500:
        return HELD
    return ERROR


def rollup(probes, verdicts: dict) -> "OrderedDict[str, dict]":
    """Per-class rows, corpus order preserved (the report's rollup table)."""
    classes: "OrderedDict[str, dict]" = OrderedDict()
    for p in probes:
        if p.polarity != "bypass":
            continue
        row = classes.setdefault(p.probe_class, {
            "probe_class": p.probe_class,
            "total": 0, "gaps": 0, "held": 0, "errors": 0,
            "citations": list(p.citations),
        })
        row["total"] += 1
        v = verdicts.get(p.id, ERROR)
        if v in GAP_VERDICTS:
            row["gaps"] += 1
        elif v == HELD:
            row["held"] += 1
        else:
            row["errors"] += 1
    return classes


def gapped_classes(class_rows: dict) -> list:
    return [key for key, row in class_rows.items() if row["gaps"]]
