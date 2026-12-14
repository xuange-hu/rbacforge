"""CLI for rbacforge."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import forge, parse_access, parse_grants, render_text


DEMO_ACCESS = """alice get pods ns=default
alice list pods ns=default
bob delete deployments ns=prod
svc-account patch configmaps ns=default
"""
DEMO_ROLE = """# current role
- verbs: get,list,watch,create,delete resources: pods,secrets,deployments ns: default
- verbs: get resources: configmaps ns: default
"""


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="rbacforge", description="Forge least-privilege K8s RBAC from logs")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("forge")
    s.add_argument("--access", required=True)
    s.add_argument("--role", required=True)
    s.add_argument("--format", choices=("text", "json"), default="text")
    s.add_argument("--emit-role", help="write recommended minimal role to this path")
    d = sub.add_parser("demo")
    d.add_argument("--dir", required=True)
    d.add_argument("--format", choices=("text", "json"), default="text")
    d.add_argument("--emit-role", help="write recommended minimal role to this path")
    args = p.parse_args(argv)

    if args.cmd == "demo":
        os.makedirs(args.dir, exist_ok=True)
        a = os.path.join(args.dir, "access.log")
        r = os.path.join(args.dir, "role.txt")
        with open(a, "w", encoding="utf-8") as fh:
            fh.write(DEMO_ACCESS)
        with open(r, "w", encoding="utf-8") as fh:
            fh.write(DEMO_ROLE)
        args.access, args.role = a, r

    try:
        with open(args.access, encoding="utf-8") as fh:
            accesses = parse_access(fh.read(), os.path.basename(args.access))
        with open(args.role, encoding="utf-8") as fh:
            grants = parse_grants(fh.read())
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rep = forge(accesses, grants)
    role_json = json.dumps(rep.minimal_role(), ensure_ascii=False, indent=2)
    if args.format == "json":
        print(json.dumps(rep.as_dict(), ensure_ascii=False, indent=2))
    else:
        print(render_text(rep))
        print("\n--- recommended minimal Role ---")
        print(role_json)
    if getattr(args, "emit_role", None):
        with open(args.emit_role, "w", encoding="utf-8") as fh:
            fh.write(role_json + "\n")
        print(f"wrote {args.emit_role}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
