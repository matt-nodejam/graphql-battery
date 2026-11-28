"""cli: runs the battery against a target and writes the evidence report.

Modes (the sibling law, machine-enforced):

  --profile <file>     full profile (minted by `serve --write-profile`
                       against a fixture, or hand-built for an engaged
                       target).
  --target <base-url>  ad-hoc profile with the default route map; loopback
                       hosts run ungated (fixture-proof mode), anything
                       off-loopback raises ConsentRequired unless --engagement
                       names a gates engagement record.

Subcommands: run / serve / selftest / list / evidence.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path

from . import classifier, context, driver, external, fixture, probespec, report

MODES = fixture.MODES


def run_battery(profile: dict, command: list[str], out_dir: str,
                stable: bool = False, engagement: str | None = None,
                name: str | None = None, **driver_kw):
    probes = probespec.generate_probes(profile)
    d = driver.Driver(profile, engagement=engagement, **driver_kw)
    probes, observations, verdicts, roll = d.run(probes)
    engagement_id = (d.engagement_record or {}).get("engagement")
    target = name or profile["base_url"]
    doc = report.build(target, probes, verdicts, observations, roll,
                       command=command, stable=stable,
                       engagement_id=engagement_id,
                       profile_desc="profile file" if profile.get("_from_file") else "ad-hoc")
    md_path, json_path = report.write(out_dir, doc)
    gaps = doc["gap_count"]
    missed = ", ".join(doc["gapped_classes"]) or "none"
    print(f"probes {doc['probe_count']}  gaps {gaps}  gapped classes: {missed}")
    print(f"report: {md_path}  json: {json_path}")
    return doc


def cmd_run(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="graphql-battery run")
    ap.add_argument("--profile", help="run profile JSON (see serve --write-profile)")
    ap.add_argument("--target", help="ad-hoc target base URL (loopback = fixture-proof, "
                                     "off-loopback requires --engagement)")
    ap.add_argument("--engagement", default=None,
                    help="gates engagement record JSON when a target is not loopback")
    ap.add_argument("--out", default="out", help="output directory (report.md + report.json)")
    ap.add_argument("--stable", action="store_true", help="byte-deterministic report (canary law)")
    ap.add_argument("--name", default=None, help="human name for the target in the report")
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--with-clairvoyance", action="store_true",
                    help="cross-check with the registered clairvoyance binary "
                         "when reachable (explicit SKIP when absent; loopback only)")
    args = ap.parse_args(argv)

    if args.profile:
        profile = context.load_profile(args.profile)
        profile["_from_file"] = True
    elif args.target:
        profile = context.make_profile(args.target)
    else:
        ap.error("one of --profile or --target is required")

    doc = run_battery(profile, ["graphql-battery", "run"] + argv, args.out,
                      stable=args.stable, engagement=args.engagement,
                      name=args.name, timeout=args.timeout)
    if args.with_clairvoyance:
        external.merge_into(args.out, doc, enabled=True)
    return 0


def cmd_serve(argv: list[str]) -> int:
    """Stand up a fixture mode locally and mint the run profile."""
    ap = argparse.ArgumentParser(prog="graphql-battery serve")
    ap.add_argument("--mode", default="introspection_on", choices=list(MODES))
    ap.add_argument("--write-profile", default=None,
                    help="mint the fixture run profile to this path (chmod 600)")
    args = ap.parse_args(argv)
    server = fixture.start_fixture(args.mode)
    try:
        profile = fixture.fixture_profile(server)
        print(f"fixture {args.mode} listening:")
        print(f"  http http://127.0.0.1:{server.server_address[1]}{profile['paths']['graphql']}")
        if args.write_profile:
            path = context.save_profile(profile, args.write_profile)
            print(f"profile: {path} (chmod 600)")
        print("run: ./graphql-battery.py run --profile "
              f"{args.write_profile or '<profile>'} --out out/demo")
        print("Ctrl-C to stop.", flush=True)
        try:
            while True:
                import time
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    finally:
        server.shutdown()
        server.server_close()
    return 0


def cmd_selftest(argv: list[str]) -> int:
    """Canary law in one command: battery vs the three fixture modes,
    determinism check."""
    sys.path.insert(0, str(Path(__file__).parent.parent))
    from tests_canary import canary_assertions  # shipped next to the tool
    ok = canary_assertions(verbose=True)
    return 0 if ok else 1


def cmd_list(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(prog="graphql-battery list")
    ap.add_argument("--class", dest="probe_class", default=None)
    args = ap.parse_args(argv)
    for p in probespec.generate_probes(context.make_profile("http://127.0.0.1:1")):
        if args.probe_class and p.probe_class != args.probe_class:
            continue
        print(f"{p.id:34} {p.probe_class:20} {p.polarity:8} "
              f"{report.request_line(p)}")
    return 0


def cmd_evidence(argv: list[str]) -> int:
    """Regenerate the hash-locked fixture evidence: all three fixture modes,
    stable reports, SHA256SUMS over the artifacts."""
    ap = argparse.ArgumentParser(prog="graphql-battery evidence")
    ap.add_argument("--out", default="out", help="evidence root (default out/)")
    args = ap.parse_args(argv)

    written: list[Path] = []
    for mode in MODES:
        server = fixture.start_fixture(mode)
        try:
            profile = fixture.fixture_profile(server)
            command = ["graphql-battery", "evidence", "--out", args.out,
                       "--mode", mode]
            doc = run_battery(profile, command,
                              str(Path(args.out) / f"fixture-{mode}"), stable=True,
                              name=f"gqlb fixture ({mode})")
            written += [Path(args.out, f"fixture-{mode}", "report.md"),
                        Path(args.out, f"fixture-{mode}", "report.json")]
            _ = doc
        finally:
            server.shutdown()
            server.server_close()

    sums_path = Path(args.out) / "SHA256SUMS"
    lines = []
    for path in sorted(written):
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {path.as_posix()}")
    sums_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"SHA256SUMS: {sums_path}")
    return 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: graphql-battery {run|serve|selftest|list|evidence} …", file=sys.stderr)
        return 2
    cmd, rest = argv[0], argv[1:]
    if cmd == "run":
        return cmd_run(rest)
    if cmd == "selftest":
        return cmd_selftest(rest)
    if cmd == "list":
        return cmd_list(rest)
    if cmd == "serve":
        return cmd_serve(rest)
    if cmd == "evidence":
        return cmd_evidence(rest)
    print(f"unknown subcommand {cmd!r}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
