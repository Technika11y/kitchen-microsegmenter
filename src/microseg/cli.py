"""CLI: `lint` a device inventory, or `generate` nftables rules from it.

Fails CLOSED — it refuses to emit firewall rules from a policy that has errors, and it
never applies anything itself. You review the output and apply it deliberately."""
import argparse
import json
import sys

from .model import Policy
from .policy import lint, has_errors
from .nftables import generate


def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    parser = argparse.ArgumentParser(prog="kitchen-microsegmenter")
    parser.add_argument("command", choices=["lint", "generate"])
    parser.add_argument("inventory", help="path to a device inventory JSON file")
    parser.add_argument("--sarif", action="store_true", help="lint: emit SARIF 2.1.0 for code scanning")
    args = parser.parse_args(argv)
    if args.sarif and args.command != "lint":
        parser.error("--sarif only applies to lint")  # exits 2

    try:
        with open(args.inventory) as fh:
            policy = Policy.from_dict(json.load(fh))
    except (OSError, ValueError) as e:  # JSONDecodeError is a ValueError
        print(f"kitchen-microsegmenter: cannot read {args.inventory}: {e}", file=sys.stderr)
        return 2

    findings = lint(policy)
    if args.sarif and args.command == "lint":
        from .sarif import to_sarif
        print(json.dumps(to_sarif(findings, args.inventory), indent=2))
        return 1 if has_errors(findings) else 0
    for f in findings:
        print(f"{f['severity'].upper():5} {f['rule']}  {f['message']}", file=sys.stderr)

    if args.command == "lint":
        return 1 if has_errors(findings) else 0

    # generate
    if has_errors(findings):
        print("refusing to generate rules: policy has errors (fail closed)", file=sys.stderr)
        return 1
    print(generate(policy))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
