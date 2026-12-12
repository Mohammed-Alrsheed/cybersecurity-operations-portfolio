"""Run each offline portfolio test suite in its own project directory."""

import re
import subprocess
import sys
from pathlib import Path


PROJECTS = (
    "endpoint-coverage-auditor",
    "email-header-triage",
    "sign-in-alert-triage",
    "appsec-release-gate",
    "access-review-workbench",
)


def main() -> int:
    root = Path(__file__).resolve().parent
    total = 0
    failed = []
    for project in PROJECTS:
        print(f"\n=== {project} ===", flush=True)
        run = subprocess.run(
            [sys.executable, "-B", "-m", "unittest", "discover", "-p", "test_*.py", "-v"],
            cwd=root / project,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            check=False,
        )
        print(run.stdout, end="", flush=True)
        count = re.search(r"^Ran (\d+) tests? in ", run.stdout, flags=re.M)
        tests = int(count.group(1)) if count else 0
        total += tests
        if run.returncode or not tests:
            failed.append(project)
    print(f"\n{total} tests ran across {len(PROJECTS)} projects.")
    if failed:
        print("Suites requiring attention: " + ", ".join(failed), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
