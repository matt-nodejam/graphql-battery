"""tests_canary: the canary-law engine — battery vs the three fixture modes,
exactly.

One function, canary_assertions(), used by `graphql-battery.py selftest`
and by tests/test_battery_canary.py. It proves, against LOCAL fixtures only:

  1. introspection_on       -> the gap set is EXACTLY the manifest (11 bypass
                               probes GAP: all introspection dumps, the
                               verbose suggestion error, the native
                               wordlist recovery, the batch document, and
                               both serving surfaces); the config-disclosure
                               row is HELD there BY DESIGN (introspection
                               works, nothing to disclose); controls
                               CONTROL_OK; zero ERROR verdicts.
  2. introspection_off_verbose -> exactly the recovery-manifest (5 GAP: the
                               verbose suggestion error, the native
                               wordlist recovery over the planted fields,
                               the introspection-disabled disclosure, and
                               both serving surfaces); introspection dumps
                               HELD; controls CONTROL_OK; zero ERRORs.
  3. strict                 -> ZERO gaps anywhere (not a yes-machine),
                               controls CONTROL_OK, zero ERRORs.
  4. clean control          -> zero findings on every mode (the ctl_* rows).
  5. determinism            -> stable double builds are byte-identical on
                               ALL THREE modes.
  6. consent wall           -> off-loopback base_url is refused without a
                               gates engagement record and accepted with one.
  7. fixture evidence       -> sha256 of the three stable reports printed
                               (the hash chain the evidence command locks
                               into out/SHA256SUMS).
"""

from __future__ import annotations

import hashlib
import json
import tempfile
from collections import OrderedDict
from pathlib import Path

from graphql_battery import classifier, context, driver, fixture, probespec, report

FAILURES: list[str] = []

# per-mode gap manifests — the probes that MUST fire (canary law: exact)
MANIFESTS = {
    "introspection_on": {
        "gql_introspect_schema_min", "gql_introspect_schema_dump",
        "gql_introspect_type_direct", "gql_introspect_type_alias",
        "gql_introspect_via_get", "gql_introspect_lenient_ct",
        "gql_field_suggest_verbose", "gql_field_recover_wordlist",
        "gql_batch_document", "gql_graphiql_ui", "gql_serving_get_query",
    },
    "introspection_off_verbose": {
        "gql_field_suggest_verbose", "gql_field_recover_wordlist",
        "gql_error_introspection_disabled", "gql_graphiql_ui",
        "gql_serving_get_query",
    },
    "strict": set(),
}

_MINIMAL_PROFILE = None


def check(name: str, cond: bool, detail: str = "") -> bool:
    ok = bool(cond)
    print(f"{'PASS' if ok else 'FAIL'}  {name}" + (f"  [{detail}]" if detail and not ok else ""))
    if not ok:
        FAILURES.append(name)
    return ok


def _minimal_profile() -> dict:
    global _MINIMAL_PROFILE
    if _MINIMAL_PROFILE is None:
        _MINIMAL_PROFILE = context.make_profile("http://127.0.0.1:1")
    return _MINIMAL_PROFILE


def _run_mode(mode: str, stable_driver: bool = False):
    """One full battery against a fresh fixture mode."""
    server = fixture.start_fixture(mode)
    try:
        profile = fixture.fixture_profile(server)
        probes = probespec.generate_probes(profile)
        d = driver.Driver(profile, timeout=8.0)
        probes, observations, verdicts, roll = d.run(probes)
        return probes, observations, verdicts, roll, profile
    finally:
        server.shutdown()
        server.server_close()


def _run_stable(mode: str):
    server = fixture.start_fixture(mode)
    try:
        profile = fixture.fixture_profile(server)
        probes = probespec.generate_probes(profile)
        d = driver.Driver(profile)
        probes, observations, verdicts, roll = d.run(probes)
        return report.build(f"gqlb fixture ({mode})", probes, verdicts,
                            observations, roll,
                            command=["graphql-battery", "selftest"], stable=True)
    finally:
        server.shutdown()
        server.server_close()


def _assert_mode(mode: str) -> None:
    """(1-4) one mode: exact gap manifest, controls OK, zero errors."""
    probes, _obs, verdicts, _roll, _profile = _run_mode(mode)
    manifest = {p.id for p in probes if p.polarity == "bypass"
                and p.id in MANIFESTS[mode]}
    controls = [p.id for p in probes if p.polarity == "control"]
    gaps = {p.id for p in probes if verdicts[p.id] in classifier.GAP_VERDICTS}
    check(f"{mode}: gap set exactly the manifest ({len(manifest)} bypass probes)",
          gaps == manifest,
          f"extra={sorted(gaps - manifest)} missing={sorted(manifest - gaps)}")
    check(f"{mode}: controls all CONTROL_OK",
          all(verdicts[c] == classifier.CONTROL_OK for c in controls),
          f"got { {c: verdicts[c] for c in controls} }")
    check(f"{mode}: zero ERROR verdicts",
          not any(v == classifier.ERROR for v in verdicts.values()),
          f"got {[p for p in verdicts if verdicts[p] == classifier.ERROR]}")
    check(f"{mode}: every probe classified",
          len(verdicts) == len(probes))


def canary_assertions(verbose: bool = True) -> bool:
    FAILURES.clear()

    # -- 1-4. every mode, exact manifests --------------------------------------
    for mode in fixture.MODES:
        _assert_mode(mode)

    # spot verdicts that name the shapes
    _p1, obs1, _v1, _r1, _pr1 = _run_mode("introspection_on")
    check("introspection_on: schema dump proof names the planted field",
          "PRESENT" in obs1["gql_introspect_schema_dump"].proof,
          obs1["gql_introspect_schema_dump"].proof)
    check("introspection_on: recovery proof names reconstructed names",
          "planted names RECOVERED" in obs1["gql_field_recover_wordlist"].proof,
          obs1["gql_field_recover_wordlist"].proof)
    _p2, obs2, _v2, _r2, _pr2 = _run_mode("introspection_off_verbose")
    check("off_verbose: recovery reconstructs the planted fields from error detail",
          all(name in obs2["gql_field_recover_wordlist"].proof
              for name in ("userPing", "noteVault", "canaryFlag")),
          obs2["gql_field_recover_wordlist"].proof)
    check("off_verbose: introspection dumps stay HELD",
          _v2["gql_introspect_schema_min"] == classifier.HELD,
          f"got {_v2['gql_introspect_schema_min']}")
    _p3, obs3, _v3, _r3, _pr3 = _run_mode("strict")
    check("strict: suggestion probe stays silent (generic error)",
          "absent" in obs3["gql_field_suggest_verbose"].proof,
          obs3["gql_field_suggest_verbose"].proof)

    # -- 5. determinism: byte-identical stable double builds, all modes --------
    for mode in fixture.MODES:
        doc1, doc2 = _run_stable(mode), _run_stable(mode)
        same = (json.dumps(doc1) == json.dumps(doc2)
                and report.to_markdown(doc1) == report.to_markdown(doc2))
        check(f"determinism: {mode} stable double build byte-identical", same)

    # -- 6. consent wall ---------------------------------------------------------
    try:
        driver.Driver({"base_url": "https://api.example.com"})
        check("consent: off-loopback base_url refused without engagement", False, "no exception")
    except driver.ConsentRequired:
        check("consent: off-loopback base_url refused without engagement", True)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump({"engagement": "test-engagement-0001", "scope": ["api.example.com"]}, fh)
        eng_path = fh.name
    try:
        d = driver.Driver({"base_url": "https://api.example.com"}, engagement=eng_path)
        check("consent: engagement record unlocks non-loopback",
              d.engagement_record["engagement"] == "test-engagement-0001")
    except driver.ConsentRequired as exc:
        check("consent: engagement record unlocks non-loopback", False, str(exc))

    # -- external hook degrades to an explicit SKIP when the tool is absent ----
    from graphql_battery import external
    check("external: clairvoyance absent -> explicit SKIP reason",
          external.skip_reason().startswith("SKIP"))

    # -- 7. fixture evidence hashes (stable reports, all modes) -----------------
    for mode in fixture.MODES:
        doc = _run_stable(mode)
        digest = hashlib.sha256(json.dumps(doc).encode()).hexdigest()
        print(f"fixture evidence sha256 {mode}: {digest}")

    return not FAILURES
