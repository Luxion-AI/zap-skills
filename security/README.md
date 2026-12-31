# `zap-skills` 4-Layer Security Verification Runbook

## Trust Boundary Note
- **PR checks (`pr-layer0-gate.yml`)** have read-only permissions and **no signing key**.
- **Layer 1 (semantic LLM audit)** runs locally against **FreeLLMAPI** (`http://127.0.0.1:31415/v1`) for *public* skills, with automatic fallback to **local Ollama** (`zap-scanner-4b` / RTX 4050 6 GB) when offline or when `--private` is passed.
- **Layer 3 signing** (`index.json.sig`) uses Ed25519. For maximum security on multi-maintainer setups, sign locally with `~/.config/zap-skills/ed25519.pem` **after** Layer 1+2 return `VERIFIED` and remove `ZAP_SKILLS_ED25519_PEM` from CI if you want pure human-gated signing.

## Local Audit Commands

```sh
# Fast Layer 0 hygiene (0 VRAM, blocks .pyc/ELF/symlinks/invisible Unicode/undeclared capabilities)
python3 security/scripts/layer0_hygiene.py skills/zap-arch-ops

# Full Layer 0 + Layer 1 audit via FreeLLMAPI (falls back to Ollama if down)
python3 security/scripts/run_pipeline.py --target skills/zap-arch-ops --output .ci/report.json

# Deep code escalation (qwen3-coder-480b-a35b-instruct on FreeLLMAPI, or qwen2.5-coder:7b locally)
python3 security/scripts/run_pipeline.py --target skills/<flagged-skill> --deep-audit

# Private / internal skill (NEVER leaves localhost)
python3 security/scripts/run_pipeline.py --target ./internal-skill --private
```

## Layer 2 — Bitdefender Agent Skill Scanner (Public Skills Only)
For public skills marked `PASS` or `NEEDS_DEEP_REVIEW`:
- Run Bitdefender Agent Skill Scanner inside your agent harness (OpenCode / Claude Code / Codex) to obtain an independent server-side LLM verdict (0 local VRAM).
- **Never** submit private/internal skills containing tokens, internal URLs, or proprietary source to external cloud scanners.

## Local Ollama Setup (RTX 4050 6 GB VRAM)

```sh
export OLLAMA_FLASH_ATTENTION=1
export OLLAMA_KV_CACHE_TYPE=q8_0
export OLLAMA_MAX_LOADED_MODELS=1
export OLLAMA_NUM_PARALLEL=1

ollama pull qwen3.5:4b
ollama create zap-scanner-4b -f security/ollama/Modelfile.qwen35-scan
```

*(For 7B/8B escalation models on a desktop running a Wayland compositor, `Modelfile.coder7b-audit` caps `num_ctx` at `4096` to avoid spilling into system RAM.)*

## Publish & Sign (`schema: 2`)

```sh
python3 scripts/build_index.py --results-json .ci/report.json
python3 scripts/sign_index.py sign --priv ~/.config/zap-skills/ed25519.pem --file index.json
```
