#!/usr/bin/env python3
"""Layer 0 hard gate & deterministic hygiene/capability validator for zap-skills.

Checks (0 VRAM, zero external Python deps):
1. Forbidden bytecode/caches (*.pyc, *.pyo, __pycache__/), native binaries (*.so, *.dll, *.dylib, *.exe, *.bin,
   plus ELF/Mach-O/PE magic headers), encrypted/nested archives, and files/skills exceeding size limits.
2. Symlinks (anywhere inside a skill directory or pointing outside skill root).
3. Invisible / bidi / Unicode Tag-block prompt-injection characters (Trojan Source, U+E0000..U+E007F, etc.).
4. Presence of SKILL.md and valid skill.meta.json (if present) + declared-vs-actual capability cross-check.
5. Supplementary regex patterns from security/policies/forbidden-patterns.yml.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import zipfile
from pathlib import Path

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
FORBIDDEN_EXTS = {".pyc", ".pyo", ".so", ".dll", ".dylib", ".exe", ".bin", ".pyd", ".class", ".wasm"}
ARCHIVE_EXTS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar"}
BINARY_MAGICS = (
    b"\x7fELF",
    b"MZ",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)
MAX_SKILL_BYTES = 5 * 1024 * 1024
MAX_FILE_BYTES = 1 * 1024 * 1024

TEXT_EXTS = {
    ".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg",
    ".py", ".sh", ".bash", ".zsh", ".fish", ".js", ".ts", ".mjs", ".cjs",
    ".rb", ".pl", ".lua", ".rs", ".go", ".c", ".h", ".zig",
}

CAP_KEYS = ("shell", "network", "filesystem_write", "read_only")
CODE_NET_RE = re.compile(r"\b(urllib|requests\.|httpx|aiohttp|fetch\(|axios|curl\s|wget\s|socket\.|http\.client)\b")
CODE_SHELL_RE = re.compile(r"\b(subprocess|os\.system|os\.popen|child_process|execSync|spawn\(|sh\s+-c|bash\s+-c)\b")
CODE_WRITE_RE = re.compile(r"\b(write_text|write_bytes|open\([^)]*['\"][wa]|fs\.write|shutil\.(copy|move|rmtree)|os\.(remove|unlink|rename))\b")


def is_hidden_unicode_injection(ch: str) -> bool:
    cp = ord(ch)
    if 0x200B <= cp <= 0x200F:  # zero-width & directional marks
        return True
    if 0x202A <= cp <= 0x202E:  # bidi embeddings/overrides (Trojan Source)
        return True
    if 0x2060 <= cp <= 0x2069:  # word joiner & bidi isolates
        return True
    if cp == 0xFEFF:  # BOM inside body
        return True
    if 0xE0000 <= cp <= 0xE007F:  # Unicode Tag block (invisible ASCII prompt smuggling)
        return True
    return False


def load_policy_rules(policy_path: Path) -> list[dict[str, str]]:
    if not policy_path.is_file():
        return []
    rules: list[dict[str, str]] = []
    cur: dict[str, str] | None = None
    for raw in policy_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line == "rules:":
            continue
        if line.startswith("- id:"):
            if cur:
                rules.append(cur)
            cur = {"id": line.split(":", 1)[1].strip()}
        elif cur is not None and ":" in line:
            k, v = line.split(":", 1)
            val = v.strip()
            if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
                val = bytes(val[1:-1], "utf-8").decode("unicode_escape")
            cur[k.strip()] = val
    if cur:
        rules.append(cur)
    return rules


def check_zip_encrypted(path: Path) -> bool:
    try:
        with zipfile.ZipFile(path) as zf:
            for info in zf.infolist():
                if info.flag_bits & 0x1:
                    return True
    except Exception:
        return False
    return False


def validate_meta(meta_path: Path) -> tuple[dict | None, list[dict]]:
    findings: list[dict] = []
    try:
        data = json.loads(meta_path.read_text(encoding="utf-8"))
    except Exception as exc:
        findings.append({"severity": "CRITICAL", "rule": "invalid-meta-json", "file": "skill.meta.json", "message": str(exc)})
        return None, findings
    if not isinstance(data, dict):
        findings.append({"severity": "CRITICAL", "rule": "invalid-meta-json", "file": "skill.meta.json", "message": "root must be object"})
        return None, findings
    caps = data.get("capabilities")
    if caps is not None:
        if not isinstance(caps, dict):
            findings.append({"severity": "HIGH", "rule": "invalid-capabilities", "file": "skill.meta.json", "message": "capabilities must be object"})
        else:
            for k in CAP_KEYS:
                if k in caps and not isinstance(caps[k], bool):
                    findings.append({"severity": "HIGH", "rule": "invalid-capabilities", "file": "skill.meta.json", "message": f"{k} must be bool"})
            if caps.get("read_only") is True and any(caps.get(k) is True for k in ("shell", "network", "filesystem_write")):
                findings.append({
                    "severity": "HIGH",
                    "rule": "capability-contradiction",
                    "file": "skill.meta.json",
                    "message": "read_only=true contradicts shell/network/filesystem_write=true",
                })
    return data, findings


def scan_skill(skill_dir: Path, policy_rules: list[dict[str, str]], max_skill_bytes: int = MAX_SKILL_BYTES) -> dict:
    findings: list[dict] = []
    skill_id = skill_dir.name
    root_real = skill_dir.resolve()

    if not ID_RE.match(skill_id):
        findings.append({"severity": "CRITICAL", "rule": "invalid-skill-id", "file": skill_id, "message": "must match ^[a-z0-9][a-z0-9_-]{0,63}$"})

    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        findings.append({"severity": "CRITICAL", "rule": "missing-skill-md", "file": "SKILL.md", "message": "missing regular SKILL.md"})
    elif skill_md.is_symlink():
        findings.append({"severity": "CRITICAL", "rule": "symlink-forbidden", "file": "SKILL.md", "message": "SKILL.md cannot be a symlink"})

    meta_data: dict | None = None
    meta_path = skill_dir / "skill.meta.json"
    if meta_path.exists() or meta_path.is_symlink():
        if meta_path.is_symlink():
            findings.append({"severity": "CRITICAL", "rule": "symlink-forbidden", "file": "skill.meta.json", "message": "symlink forbidden"})
        else:
            meta_data, meta_findings = validate_meta(meta_path)
            findings.extend(meta_findings)

    total_bytes = 0
    detected_caps = {"shell": False, "network": False, "filesystem_write": False}

    for cur_root, dirs, files in os.walk(skill_dir, followlinks=False):
        cur_p = Path(cur_root)
        for dname in list(dirs):
            dp = cur_p / dname
            rel = dp.relative_to(skill_dir).as_posix()
            if dname == "__pycache__":
                findings.append({"severity": "CRITICAL", "rule": "forbidden-bytecode-dir", "file": rel, "message": "__pycache__ forbidden"})
                dirs.remove(dname)
            elif dp.is_symlink():
                target = os.readlink(dp)
                escapes = True
                try:
                    resolved = dp.resolve()
                    escapes = not str(resolved).startswith(str(root_real) + os.sep)
                except Exception:
                    pass
                findings.append({
                    "severity": "CRITICAL",
                    "rule": "symlink-escape" if escapes else "symlink-forbidden",
                    "file": rel,
                    "message": f"symlink directory forbidden (-> {target})",
                })
                dirs.remove(dname)

        for fname in sorted(files):
            fp = cur_p / fname
            rel = fp.relative_to(skill_dir).as_posix()
            if fp.is_symlink():
                findings.append({"severity": "CRITICAL", "rule": "symlink-forbidden", "file": rel, "message": "symlink file forbidden"})
                continue
            if not fp.is_file():
                findings.append({"severity": "CRITICAL", "rule": "special-file", "file": rel, "message": "non-regular file forbidden"})
                continue

            size = fp.stat().st_size
            total_bytes += size
            if size > MAX_FILE_BYTES:
                findings.append({"severity": "CRITICAL", "rule": "file-too-large", "file": rel, "message": f"{size} bytes > {MAX_FILE_BYTES}"})
                continue

            ext = fp.suffix.lower()
            if ext in FORBIDDEN_EXTS:
                findings.append({"severity": "CRITICAL", "rule": "forbidden-binary-ext", "file": rel, "message": f"extension {ext} forbidden"})
                continue

            raw = fp.read_bytes()
            if any(raw.startswith(m) for m in BINARY_MAGICS):
                findings.append({"severity": "CRITICAL", "rule": "forbidden-binary-magic", "file": rel, "message": "native executable/shared-library magic header"})
                continue

            if ext in ARCHIVE_EXTS:
                sev = "CRITICAL" if (ext == ".zip" and check_zip_encrypted(fp)) else "HIGH"
                msg = "encrypted archive forbidden" if sev == "CRITICAL" else "nested archive forbidden (commit source files instead)"
                findings.append({"severity": sev, "rule": "nested-archive", "file": rel, "message": msg})
                continue

            is_text = ext in TEXT_EXTS or fname in {"Makefile", "Dockerfile", "SKILL.md"}
            if not is_text:
                continue

            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                findings.append({"severity": "HIGH", "rule": "non-utf8-text", "file": rel, "message": "text file is not valid UTF-8"})
                continue

            # Unicode invisible / bidi / Tag-block smuggling detection
            for line_no, line in enumerate(text.splitlines(), 1):
                if any(is_hidden_unicode_injection(ch) for ch in line):
                    findings.append({
                        "severity": "CRITICAL",
                        "rule": "invisible-unicode-injection",
                        "file": rel,
                        "line": line_no,
                        "message": "contains hidden zero-width, bidi override, or Unicode tag characters",
                    })
                    break

            # Policy regex checks
            for rule in policy_rules:
                pat = rule.get("regex", "")
                if not pat:
                    continue
                for line_no, line in enumerate(text.splitlines(), 1):
                    if line.lstrip().startswith("#") and ext in {".py", ".sh", ".bash", ".zsh"}:
                        continue
                    if re.search(pat, line, re.IGNORECASE):
                        findings.append({
                            "severity": rule.get("severity", "HIGH"),
                            "rule": rule.get("id", "policy"),
                            "file": rel,
                            "line": line_no,
                            "message": rule.get("message", "policy match"),
                        })

            # Detect actual code capabilities in executable/script files
            if ext in {".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".mjs", ".cjs", ".rb"}:
                if CODE_NET_RE.search(text):
                    detected_caps["network"] = True
                if CODE_SHELL_RE.search(text):
                    detected_caps["shell"] = True
                if CODE_WRITE_RE.search(text):
                    detected_caps["filesystem_write"] = True

    if total_bytes > max_skill_bytes:
        findings.append({"severity": "CRITICAL", "rule": "skill-too-large", "file": skill_id, "message": f"{total_bytes} bytes > {max_skill_bytes}"})

    # Cross-check declared vs detected script capabilities (prevents false read_only labels)
    if meta_data and isinstance(meta_data.get("capabilities"), dict):
        dc = meta_data["capabilities"]
        for cap in ("shell", "network", "filesystem_write"):
            if detected_caps[cap] and dc.get(cap) is not True:
                findings.append({
                    "severity": "HIGH",
                    "rule": "undeclared-capability",
                    "file": "skill.meta.json",
                    "message": f"script exhibits `{cap}` usage but skill.meta.json does not declare {cap}=true",
                })

    severities = [f["severity"] for f in findings]
    if "CRITICAL" in severities:
        status = "REJECTED_L0"
    elif "HIGH" in severities:
        status = "REJECTED_L0"
    elif "MEDIUM" in severities:
        status = "WARN_L0"
    else:
        status = "PASS"

    return {
        "skill": skill_id,
        "status": status,
        "size_bytes": total_bytes,
        "detected_capabilities": detected_caps,
        "declared_capabilities": meta_data.get("capabilities") if meta_data else None,
        "findings": findings,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("targets", nargs="+", type=Path, help="Skill directories to check")
    ap.add_argument("--policy", type=Path, default=Path(__file__).resolve().parent.parent / "policies" / "forbidden-patterns.yml")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--output", type=Path)
    args = ap.parse_args()

    rules = load_policy_rules(args.policy)
    results = [scan_skill(t, rules) for t in args.targets]
    rejected = any(r["status"] == "REJECTED_L0" for r in results)

    payload = json.dumps({"results": results, "rejected": rejected}, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload + "\n", encoding="utf-8")

    if args.json:
        print(payload)
    else:
        for r in results:
            print(f"[L0] {r['skill']}: {r['status']} ({r['size_bytes']} B, {len(r['findings'])} finding(s))")
            for f in r["findings"]:
                loc = f"{f['file']}:{f['line']}" if "line" in f else f["file"]
                print(f"     - [{f['severity']}] {f['rule']} @ {loc}: {f['message']}")

    return 1 if rejected else 0


if __name__ == "__main__":
    raise SystemExit(main())
