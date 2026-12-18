"""Replay only the three bundled examples. Print the receipt to stdout."""
import hashlib
import json
from pathlib import Path

import before
import bug
import fixed

ROOT = Path(__file__).parent
AUTHOR_TESTS = [(1600, 100, 0), (1000, 0, 0), (999, 0, 60)]


def digest(name):
    return hashlib.sha256((ROOT / name).read_bytes()).hexdigest()


def record():
    policy = json.loads((ROOT / "policy.json").read_bytes())
    versions = {"before": before, "bug": bug, "fixed": fixed}
    scenarios = []
    for basket, coupon, expected in policy["examples"]:
        actual = {name: module.shipping(basket, coupon) for name, module in versions.items()}
        scenarios.append(dict(basket=basket, coupon=coupon, expected=expected, observed=actual))
    tests = [dict(basket=b, coupon=c, expected=e, observed=bug.shipping(b, c))
             for b, c, e in AUTHOR_TESTS]
    files = ["before.py", "bug.py", "fixed.py", "policy.json", "run.py"]
    return {"sha256": {name: digest(name) for name in files},
            "author_tests_on_proposal": tests, "scenarios": scenarios}


if __name__ == "__main__":
    print(json.dumps(record(), indent=2))
