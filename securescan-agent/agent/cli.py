"""
SecureScan Agent — Local Framework Discovery & Privacy-Preserving Auditor.
Runs on authorized customer infrastructure, makes outbound authenticated connections,
and transmits redacted findings instead of raw source code or DB records (securescan.pdf p. 7).
"""

import argparse
import json
from pathlib import Path

FRAMEWORK_INDICATORS: list[tuple[str, str]] = [
    ("artisan", "Laravel / PHP"),
    ("composer.json", "PHP"),
    ("wp-includes", "WordPress"),
    ("manage.py", "Django"),
    ("next.config.js", "Next.js"),
    ("next.config.mjs", "Next.js"),
    ("package.json", "Node.js / JavaScript"),
    ("requirements.txt", "Python"),
]


def discover_frameworks(root_dir: Path) -> list[str]:
    detected: list[str] = []
    for indicator, framework in FRAMEWORK_INDICATORS:
        if (root_dir / indicator).exists() and framework not in detected:
            detected.append(framework)
    return detected


def main() -> None:
    parser = argparse.ArgumentParser(description="SecureScan local discovery & audit agent")
    parser.add_argument("--path", type=Path, required=True, help="Approved local application root")
    args = parser.parse_args()

    target = args.path.resolve()
    if not target.exists() or not target.is_dir():
        raise SystemExit(f"Approved directory does not exist: {target}")

    report = {
        "agent_version": "0.1.0",
        "scanned_root": str(target),
        "detected_frameworks": discover_frameworks(target),
        "mode": "non_destructive_discovery",
    }
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
