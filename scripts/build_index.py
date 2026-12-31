#!/usr/bin/env python3
"""Build deterministic .tar.gz archives and schema-v2 index.json for Luxion-AI/zap-skills.

Single source of truth (no duplicate registry/manifest.json):
- Preserves top-level keys consumed by zap-next v0.5.x
- Adds monotonic `sequence`, `capabilities` (from skill.meta.json), per-file `files` SHA-256 map,
  and `verification` audit metadata.
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import io
import json
import os
import re
import tarfile
from pathlib import Path

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def parse_frontmatter(skill_md: Path) -> dict[str, str]:
    text = skill_md.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    if not text.startswith("---\n"):
        return meta
    end = text.find("\n---", 4)
    if end == -1:
        return meta
    for raw in text[4:end].splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        meta[k.strip()] = v.strip().strip('"').strip("'")
    return meta


def load_skill_meta(skill_dir: Path) -> dict:
    p = skill_dir / "skill.meta.json"
    if not p.is_file() or p.is_symlink():
        return {}
    return json.loads(p.read_text(encoding="utf-8"))


def pack_skill_deterministic(skill_dir: Path, out_tar: Path) -> tuple[str, int, dict[str, str]]:
    skill_id = skill_dir.name
    if not ID_RE.match(skill_id):
        raise ValueError(f"invalid skill id: {skill_id!r}")
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file() or skill_md.is_symlink():
        raise ValueError(f"missing regular SKILL.md in {skill_dir}")

    files: list[Path] = []
    for root, dirs, filenames in os.walk(skill_dir, followlinks=False):
        root_p = Path(root)
        dirs[:] = sorted(d for d in dirs if not d.startswith(".") and d != "__pycache__")
        for d in dirs:
            dp = root_p / d
            if dp.is_symlink():
                raise ValueError(f"symlink directory forbidden in skill: {dp}")
        for fn in sorted(filenames):
            if fn.startswith(".") or fn.endswith((".pyc", ".pyo")):
                continue
            fp = root_p / fn
            if fp.is_symlink():
                raise ValueError(f"symlink file forbidden in skill: {fp}")
            if fp.is_file():
                files.append(fp)

    file_hashes: dict[str, str] = {}
    raw_buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=raw_buf, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            for fp in files:
                rel = fp.relative_to(skill_dir).as_posix()
                data = fp.read_bytes()
                file_hashes[rel] = hashlib.sha256(data).hexdigest()
                info = tarfile.TarInfo(name=f"{skill_id}/{rel}")
                info.size = len(data)
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o755 if os.access(fp, os.X_OK) else 0o644
                tf.addfile(info, io.BytesIO(data))

    payload = raw_buf.getvalue()
    out_tar.parent.mkdir(parents=True, exist_ok=True)
    out_tar.write_bytes(payload)
    digest = hashlib.sha256(payload).hexdigest()
    return digest, len(payload), file_hashes


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="Luxion-AI/zap-skills")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--scan-status", default="pending-ci", choices=["pending-ci", "verified", "layer0-verified"])
    ap.add_argument("--scanner", default="zap-skills-4layer")
    ap.add_argument("--results-json", help="Optional JSON mapping skill_id -> status or run_pipeline report")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    skills_root = root / "skills"
    dist_root = root / "dist"
    dist_root.mkdir(parents=True, exist_ok=True)

    index_path = root / "index.json"
    prev_seq = 0
    if index_path.is_file():
        try:
            prev_seq = int(json.loads(index_path.read_text(encoding="utf-8")).get("sequence", 0))
        except Exception:
            prev_seq = 0

    scan_map: dict[str, str] = {}
    verif_map: dict[str, dict] = {}
    if args.results_json:
        raw_res = json.loads(Path(args.results_json).read_text(encoding="utf-8"))
        if isinstance(raw_res, dict) and "reports" in raw_res:
            for rep in raw_res["reports"]:
                sid = rep["skill"]
                ver = rep.get("verdict", "pending-ci")
                scan_map[sid] = "verified" if ver == "VERIFIED" else ("layer0-verified" if ver == "PASS_L0_ONLY" else ver.lower())
                verif_map[sid] = {
                    "layer0_hygiene": rep.get("layer0_hygiene"),
                    "backend": rep.get("backend"),
                    "llm_judge_model": rep.get("llm_judge_model"),
                    "llm_judge_severity": rep.get("llm_judge_severity"),
                    "risk_score": rep.get("nvidia_risk_score"),
                    "verdict": ver,
                }
        elif isinstance(raw_res, dict):
            scan_map = {k: str(v) for k, v in raw_res.items()}

    valid_ids = {
        p.name for p in sorted(skills_root.iterdir()) if p.is_dir() and not p.name.startswith(".")
    } if skills_root.is_dir() else set()
    for old in dist_root.glob("*.tar.gz"):
        sid = old.name[: -len(".tar.gz")]
        if sid not in valid_ids:
            old.unlink()

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entries = []
    for sid in sorted(valid_ids):
        skill_dir = skills_root / sid
        fm = parse_frontmatter(skill_dir / "SKILL.md")
        sm = load_skill_meta(skill_dir)
        tar_path = dist_root / f"{sid}.tar.gz"
        sha256, size_bytes, file_hashes = pack_skill_deterministic(skill_dir, tar_path)
        status = scan_map.get(sid, args.scan_status)
        caps = sm.get("capabilities") or {
            "shell": False,
            "network": False,
            "filesystem_write": False,
            "read_only": False,
        }
        entry = {
            "id": sid,
            "name": sm.get("name") or fm.get("name", sid),
            "version": sm.get("version") or fm.get("version", "1.0.0"),
            "description": sm.get("description") or fm.get("description", ""),
            "archive_url": f"https://raw.githubusercontent.com/{args.repo}/{args.branch}/dist/{sid}.tar.gz",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "source": args.repo,
            "scan_status": status,
            "scanner": args.scanner,
            "capabilities": caps,
            "files": file_hashes,
        }
        if sid in verif_map:
            entry["verification"] = {**verif_map[sid], "checked_at": now_iso}
        entries.append(entry)

    index = {
        "schema": 2,
        "sequence": prev_seq + 1,
        "mirror": args.repo,
        "generated_at": now_iso,
        "skills": entries,
    }
    index_path.write_text(json.dumps(index, indent=2) + "\n", encoding="utf-8")
    print(f"Built schema-v2 index.json (sequence={index['sequence']}) with {len(entries)} skill(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
