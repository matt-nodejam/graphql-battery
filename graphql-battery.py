#!/usr/bin/env python3
"""graphql-battery: introspection, field-suggestion recovery, error-detail
disclosure and serving-surface checks for GraphQL endpoints — one battery,
declarative corpus, evidence-grade output.

Usage:
    ./graphql-battery.py selftest                        # canary law: battery vs local fixtures
    ./graphql-battery.py list                            # dump the probe corpus
    ./graphql-battery.py serve --mode introspection_on --write-profile out/profile.json
    ./graphql-battery.py run --target http://127.0.0.1:8787 --out out/demo
    ./graphql-battery.py evidence                        # regenerate hash-locked fixture evidence

Stdlib-only; python >= 3.12. Loopback targets run ungated (fixture-proof);
anything off-loopback requires --engagement <gates engagement record>. Docs:
README.md.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from graphql_battery.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
