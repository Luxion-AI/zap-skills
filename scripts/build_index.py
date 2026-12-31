#!/usr/bin/env python3
"""Build deterministic .tar.gz archives and schema-v2 index.json for Luxion-AI/zap-skills.

Single source of truth:
- Preserves top-level keys consumed by zap-next v0.5.x
- Preserves SHA-256-pinned LLM attestations from security/attestations/<id>.json (or previous index.json)
  so CI running `--no-llm` never downgrades a skill already verified through all 4 layers.
- Invalidates attestation automatically if even 1 byte of the skill archive changes.
- Keeps `sequence` and `generated_at` unchanged on true no-op rebuilds.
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


def load_attestation(att_dir: Path, skill_id: str, sha256: str) -> dict | None:
    p = att_dir / f"{skill_id}.json"
    if not p.is_file() or p.is_symlink():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if data.get("sha256") == sha256 and data.get("verdict") == "VERIFIED":
            return data
    except Exception:
        return None
    return None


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


def normalize_for_diff(entries: list[dict]) -> list[dict]:
    out = []
    for e in entries:
        c = dict(e)
        if "verification" in c and isinstance(c["verification"], dict):
            v = dict(c["verification"])
            v.pop("checked_at", None)
            c["verification"] = v
        out.append(c)
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="Luxion-AI/zap-skills")
    ap.add_argument("--branch", default="main")
    ap.add_argument("--scan-status", default="pending-ci", choices=["pending-ci", "verified", "layer0-verified"])
    ap.add_argument("--scanner", default="zap-skills-4layer")
    ap.add_argument("--results-json", help="Optional JSON mapping skill_id -> status or run_pipeline report")
    ap.add_argument("--write-attestations", action="store_true", help="Write security/attestations/<id>.json for VERIFIED skills")
    args = ap.parse_args()

    root = Path(__file__).resolve().parent.parent
    skills_root = root / "skills"
    dist_root = root / "dist"
    att_dir = root / "security" / "attestations"
    dist_root.mkdir(parents=True, exist_ok=True)

    index_path = root / "index.json"
    prev_index: dict = {}
    prev_seq = 0
    prev_by_id: dict[str, dict] = {}
    if index_path.is_file():
        try:
            prev_index = json.loads(index_path.read_text(encoding="utf-8"))
            prev_seq = int(prev_index.get("sequence", 0))
            for ps in prev_index.get("skills", []):
                if isinstance(ps, dict) and "id" in ps:
                    prev_by_id[ps["id"]] = ps
        except Exception:
            prev_index = {}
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
                    "cisco_severity": rep.get("cisco_static_severity"),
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
        verif = dict(verif_map[sid]) if sid in verif_map else None

        if args.write_attestations and status == "verified" and verif is not None:
            att_dir.mkdir(parents=True, exist_ok=True)
            att_payload = {"skill": sid, "sha256": sha256, **verif, "checked_at": now_iso}
            (att_dir / f"{sid}.json").write_text(json.dumps(att_payload, indent=2) + "\n", encoding="utf-8")

        # Preserve SHA-256-pinned full 4-layer attestation across --no-llm CI rebuilds.
        if status != "verified":
            att = load_attestation(att_dir, sid, sha256)
            if att is not None:
                status = "verified"
                verif = {k: v for k, v in att.items() if k not in ("skill", "sha256")}
            elif sid in prev_by_id:
                pe = prev_by_id[sid]
                if pe.get("sha256") == sha256 and pe.get("scan_status") == "verified":
                    status = "verified"
                    verif = pe.get("verification")

        caps = sm.get("capabilities") or {
            "shell": False,
            "network": False,
            "filesystem_write": False,
            "read_only": False,
        }
        entry: dict = {
            "id": sid,
            "name": sm.get("name") or fm.get("name", sid),
            "version": sm.get("version") or fm.get("version", "1.0.0"),
            "description": sm.get("description") or fm.get("description", ""),
            "archive_url": f"https://raw.githubusercontent.com/{args.repo}/{args.branch}/dist/{sid}.tar.gz",
            "sha256": sha256,
            "size_bytes": size_bytes,
            "source": sm.get("source_repo") or args.repo,
            "license": sm.get("license") or "MIT",
            "scan_status": status,
            "scanner": args.scanner,
            "capabilities": caps,
            "files": file_hashes,
        }
        if sm.get("source_repo"):
            entry["source_repo"] = sm["source_repo"]
        if sm.get("source_url"):
            entry["source_url"] = sm["source_url"]
        if sm.get("source_commit"):
            entry["source_commit"] = sm["source_commit"]
        if sm.get("author"):
            entry["author"] = sm["author"]
        if verif is not None:
            entry["verification"] = verif if "checked_at" in verif else {**verif, "checked_at": now_iso}
        entries.append(entry)

    unchanged = (
        prev_index.get("schema") == 2
        and prev_index.get("mirror") == args.repo
        and normalize_for_diff(prev_index.get("skills", [])) == normalize_for_diff(entries)
    )
    if unchanged:
        print(f"index.json unchanged (sequence={prev_seq}, {len(entries)} skill(s)).")
        return 0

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
