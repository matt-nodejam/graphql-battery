"""external: the OPTIONAL hook to the registered class-standard tool.

clairvoyance is registered (security/tools/registry.yaml: PyPI clairvoyance
2.5.5 in a venv on the box) and recovers schema names when introspection is
off — the same method our `field_recovery` probe implements natively. The
hook is an optional cross-check: when the binary is reachable the CLI can
run it against a LOOPBACK target and merge its recovered names; when absent
it degrades to an explicit SKIP reason. Tests never require it, and nothing
is ever downloaded, fetched or installed here (no-egress law).
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from urllib.parse import urlsplit

CLAIRVOYANCE_CANDIDATES = (
    os.environ.get("GQLB_CLAIRVOYANCE", ""),
    "/home/nodejam/tools/clairvoyance-venv/bin/clairvoyance",
)
LOOPBACK_HOSTS = {"127.0.0.1", "::1", "localhost"}


def find_clairvoyance() -> str:
    """The registered clairvoyance binary, or '' when absent."""
    for candidate in CLAIRVOYANCE_CANDIDATES:
        if candidate and Path(candidate).exists():
            return candidate
    return ""


def skip_reason() -> str:
    return ("SKIP: registered clairvoyance not found (looked in "
            "$GQLB_CLAIRVOYANCE and the registry venv path); install per "
            "security/tools/registry.yaml to enable the cross-check — our "
            "native recovery probe stands on its own")


def clairvoyance_verdicts(binary: str, endpoint_url: str,
                          timeout: float = 120.0) -> dict:
    """Run clairvoyance against a LOOPBACK endpoint and merge its recovered
    names. Returns {tool, status: ok|refused|error, reason, names: [...]}.
    Detection-only: the tool's output JSON is READ, never executed.

    Invocation notes from the 2026-11-28 box verification: clairvoyance 2.5.5
    takes the URL POSITIONALLY (there is no -u flag — the earlier default
    guessed `-u` and exit-2'd), and its brute force needs -w WORDLIST, so the
    hook writes the battery's own bounded DEFAULT_FIELDS list to a temp file
    and passes it. GQLB_CLAIRVOYANCE_ARGS overrides the whole argv template
    ({url}, {out}, {words} placeholders)."""
    host = (urlsplit(endpoint_url).hostname or "").lower()
    if host not in LOOPBACK_HOSTS:
        return {"tool": "clairvoyance", "status": "refused",
                "reason": f"target host {host!r} is not loopback (no-egress law)",
                "names": []}
    # absolute paths: the subprocess runs with cwd=venv/bin, so a relative
    # -o/-w would point somewhere the tool cannot see (the 2026-11-28 box
    # verification caught this as an argparse exit 2 on the -w file)
    out_path = (Path(endpoint_url.replace("://", "_").replace("/", "_")
                or "cvout").with_suffix(".schema.json")).resolve()
    words_path = out_path.with_suffix(".words.txt")
    template = os.environ.get("GQLB_CLAIRVOYANCE_ARGS", "")
    if template:
        argv = [part.replace("{url}", endpoint_url)
                .replace("{out}", str(out_path))
                .replace("{words}", str(words_path))
                for part in template.split()]
    else:
        from .context import DEFAULT_FIELDS
        words_path.write_text("\n".join(DEFAULT_FIELDS) + "\n",
                              encoding="utf-8")
        argv = [binary, endpoint_url, "-o", str(out_path),
                "-w", str(words_path), "-c", "2"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True,
                              timeout=timeout,
                              cwd=str(Path(binary).parent))
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"tool": "clairvoyance", "status": "error",
                "reason": f"invocation failed: {exc}", "names": []}
    names: list = []
    try:
        schema = json.loads(out_path.read_text(encoding="utf-8"))
        for t in schema.get("types", []):
            for f in t.get("fields", []) or []:
                if f.get("name") and f["name"] not in names:
                    names.append(f["name"])
    except (OSError, ValueError):
        pass
    status = "ok" if proc.returncode == 0 else "error"
    reason = "" if status == "ok" else \
        f"exit {proc.returncode}: {(proc.stderr or proc.stdout or '')[:400]}"
    return {"tool": "clairvoyance", "status": status, "reason": reason,
            "names": names}


def merge_into(out_dir, doc: dict, enabled: bool) -> str:
    """Write <out_dir>/external-clairvoyance.txt when the hook is enabled:
    the merged names, or the explicit SKIP line. Returns the path ('' when
    the hook is off)."""
    if not enabled:
        return ""
    binary = find_clairvoyance()
    if binary:
        verdict = clairvoyance_verdicts(binary, doc["target"])
    else:
        verdict = {"tool": "clairvoyance", "status": "skip",
                   "reason": skip_reason(), "names": []}
    lines = [
        f"# external cross-check — {verdict['tool']}",
        f"target: {doc['target']}",
        f"run: {doc['run_id']} ({doc['probe_count']} corpus probes)",
        f"status: {verdict['status']}",
    ]
    if verdict["reason"]:
        lines.append(f"reason: {verdict['reason']}")
    lines.append(f"recovered names: {', '.join(verdict['names']) or 'none'}")
    lines.append("")
    lines.append("our native recovery verdict stands independently of this "
                 "cross-check (canary law).")
    from pathlib import Path as _P
    path = _P(out_dir) / "external-clairvoyance.txt"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"clairvoyance cross-check: {verdict['status']}"
          + ((f" ({verdict['reason']}"[:160] + ")") if verdict["reason"] else ""))
    print(f"external: {path}")
    return str(path)
