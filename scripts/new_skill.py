#!/usr/bin/env python3
"""Scaffold a new zap-skills package with SKILL.md and skill.meta.json."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def main() -> int:
    ap = argparse.ArgumentParser(description="Create a new skill skeleton in skills/<id>/")
    ap.add_argument("skill_id", help="Lowercase alphanumeric ID with - or _ (max 64 chars)")
    ap.add_argument("--description", default="Describe what this skill does and when an agent should load it.")
    ap.add_argument("--version", default="1.0.0")
    ap.add_argument("--author", default="Luxion-AI")
    ap.add_argument("--license", default="MIT")
    ap.add_argument("--source-url", default="")
    ap.add_argument("--shell", action="store_true")
    ap.add_argument("--network", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--read-only", action="store_true")
    args = ap.parse_args()

    if not ID_RE.match(args.skill_id):
        print(f"error: invalid skill id {args.skill_id!r} (must match ^[a-z0-9][a-z0-9_-]{{0,63}}$)", file=sys.stderr)
        return 1

    root = Path(__file__).resolve().parent.parent
    skill_dir = root / "skills" / args.skill_id
    if skill_dir.exists():
        print(f"error: {skill_dir} already exists", file=sys.stderr)
        return 1

    if args.read_only and (args.shell or args.network or args.write):
        print("error: --read-only cannot be combined with --shell, --network, or --write", file=sys.stderr)
        return 1

    skill_dir.mkdir(parents=True)
    skill_md = f"""---
name: {args.skill_id}
description: {json.dumps(args.description)}
version: {args.version}
---

# {args.skill_id}

{args.description}

## Instructions
- Add concise, actionable steps here.
- Never embed secrets, credentials, or unsafe shell pipelines (`curl | sh`).
"""
    (skill_dir / "SKILL.md").write_text(skill_md, encoding="utf-8")

    meta = {
        "name": args.skill_id,
        "version": args.version,
        "description": args.description,
        "author": args.author,
        "license": args.license,
        "source_url": args.source_url,
        "capabilities": {
            "shell": args.shell,
            "network": args.network,
            "filesystem_write": args.write,
            "read_only": args.read_only or not (args.shell or args.network or args.write),
        },
    }
    (skill_dir / "skill.meta.json").write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")
    print(f"Created {skill_dir}")
    print(f"Next: python3 security/scripts/run_pipeline.py --target skills/{args.skill_id}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
