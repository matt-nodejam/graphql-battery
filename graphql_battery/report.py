"""report: deterministic, evidence-grade output (markdown + JSON).

The shape the lane's report-triage / should-i-submit gates consume, per the
sibling-battery pattern: header with the exact command line + corpus hash,
the verdict summary naming the gapped classes, per-class rollup, controls,
then every probe with its request line, its PROOF (the declared detection
signal's observed output, verbatim), and the verdict. Byte-deterministic in
--stable mode (no clock, fixed run id) so double runs diff clean — the
canary-law evidence pattern.

SECRETS LAW: nothing here carries credentials. Request lines record
method/path/shape only; the fixture's markers are canary strings minted from
probe ids.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sys
from collections import OrderedDict

from . import classifier, probespec

TOOL = "graphql-battery/0.1.0"

VERDICT_ORDER = [
    classifier.GAP_INTROSPECTION, classifier.GAP_SUGGEST,
    classifier.GAP_RECOVER, classifier.GAP_DISCLOSE, classifier.GAP_ENDPOINT,
    classifier.HELD, classifier.CONTROL_OK, classifier.CONTROL_FAIL,
    classifier.ERROR,
]


def request_line(probe) -> str:
    """One-line request description (no header values, secrets law)."""
    spec = probe.spec
    send = spec.get("send", {})
    if spec.get("flow") == "wordlist_recovery":
        return f"POST {send.get('path', '/graphql')} wordlist x{len(spec.get('wordlist', []))}"
    shape = ""
    if send.get("batch"):
        shape = " +batch"
    elif send.get("raw_body"):
        shape = " +raw-body"
    elif send.get("method", "POST") == "GET":
        shape = " +?query=" if send.get("query") else " +accept-negotiation"
    return f"{send.get('method', 'POST')} {send.get('path', '/graphql')}{shape}"


def build(target_desc: str, probes, verdicts: OrderedDict,
          observations: dict, roll: OrderedDict, command: list[str],
          stable: bool = False, engagement_id: str | None = None,
          profile_desc: str = "") -> dict:
    gap_count = sum(1 for v in verdicts.values() if v in classifier.GAP_VERDICTS)
    class_rows = classifier.rollup(probes, verdicts)
    doc = OrderedDict()
    doc["tool"] = TOOL
    doc["mode"] = "stable" if stable else "run"
    doc["run_id"] = "stable" if stable else hashlib.sha256(
        (target_desc + json.dumps(verdicts, sort_keys=True)).encode()).hexdigest()[:16]
    doc["target"] = target_desc
    if profile_desc:
        doc["profile"] = profile_desc
    doc["command"] = command
    doc["python"] = sys.version.split()[0]
    doc["platform"] = platform.platform()
    doc["probe_corpus_sha256"] = probespec.corpus_sha256()
    doc["probe_count"] = len(probes)
    doc["gap_count"] = gap_count
    doc["gapped_classes"] = classifier.gapped_classes(class_rows)
    if engagement_id:
        doc["engagement"] = engagement_id
    doc["class_rollup"] = class_rows
    doc["controls"] = [
        OrderedDict(id=p.id, verdict=verdicts[p.id], proof=observations[p.id].proof)
        for p in probes if p.polarity == "control"
    ]
    doc["probes"] = [
        OrderedDict(
            id=p.id,
            cls=p.probe_class,
            family=p.family,
            request=request_line(p),
            signal=p.signal,
            proof=observations[p.id].proof,
            verdict=verdicts[p.id],
            expect=p.expect,
            citations=list(p.citations),
        )
        for p in probes
    ]
    return doc


def to_markdown(doc: dict) -> str:
    lines = []
    a = lines.append
    a(f"# GraphQL battery report — {doc['target']}")
    a("")
    a(f"run `{doc['run_id']}` · {doc['tool']} · python {doc['python']} · {doc['platform']}")
    a("")
    a(f"command: `{' '.join(doc['command'])}`")
    a("")
    a(f"corpus: sha256 `{doc['probe_corpus_sha256'][:16]}…` · "
      f"{doc['probe_count']} probes")
    if doc.get("profile"):
        a(f"profile: {doc['profile']}")
    if doc.get("engagement"):
        a(f"engagement: `{doc['engagement']}` (gates record)")
    a("")
    a("## Verdict")
    a("")
    gapped = doc["gapped_classes"]
    if gapped:
        a(f"**GAPS: {doc['gap_count']}** — gapped classes: " + ", ".join(gapped))
    else:
        a(f"**No gaps detected** across {doc['probe_count']} probes "
          "(see controls below before trusting this).")
    a("")
    a("| class | total | gaps | held | errors |")
    a("|---|---|---|---|---|")
    for key, row in doc["class_rollup"].items():
        a(f"| `{key}` | {row['total']} | **{row['gaps']}** | {row['held']} | {row['errors']} |")
    a("")
    a("## Controls")
    a("")
    a("| control | verdict | proof |")
    a("|---|---|---|")
    for c in doc["controls"]:
        a(f"| `{c['id']}` | {c['verdict']} | {c['proof']} |")
    a("")
    a("## Per-probe evidence")
    a("")
    a("| probe | class | request | proof | verdict |")
    a("|---|---|---|---|---|")
    for p in doc["probes"]:
        a(f"| `{p['id']}` | {p['cls']} | `{p['request']}` | "
          f"{p['proof']} | **{p['verdict']}** |")
    a("")
    cites = OrderedDict()
    for p in doc["probes"]:
        for c in p["citations"]:
            cites.setdefault(c, p["id"])
    if cites:
        a("## Citations")
        a("")
        for c, pid in cites.items():
            a(f"- `{c}` — first carried by `{pid}`")
        a("")
    return "\n".join(lines) + "\n"


def write(out_dir, doc: dict) -> tuple[str, str]:
    from pathlib import Path
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    md_path = out / "report.md"
    json_path = out / "report.json"
    md_path.write_text(to_markdown(doc), encoding="utf-8")
    json_path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return str(md_path), str(json_path)
