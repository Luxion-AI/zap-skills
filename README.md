<div align="center">

# zap-skills

**Curated, SHA-256-pinned, Ed25519-signed, 4-layer verified AI agent skill mirror for [`zap-next`](https://github.com/Luxion-AI/zap-next).**

**51 skills** · **51 full 4-layer `verified`** · **0 `layer0-verified`** · `schema: 2` · `sequence: 3`

</div>

---

## Trust Chain (4-Layer Defense)

1. **Layer 0 — Hard Hygiene Gate (`security/scripts/layer0_hygiene.py`):** blocks symlinks, native binaries (`ELF`/`PE`/`Mach-O`), bytecode/nested archives, invisible Unicode / Trojan Source bidi / Tag-block smuggling, policy regex hits, and `read_only` capability contradictions.
2. **Layer 1 — Dual Static Scanners:** runs **[NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector)** (`v2.14.0`) and **[Cisco `cisco-ai-skill-scanner`](https://github.com/cisco-ai-defense/skill-scanner)** (`v2.3.4`) on every skill folder.
3. **Layer 2 — LLM Judge (local verification):** evaluates semantic intent, hidden prompt injections, and capability alignment using pinned judge models via FreeLLMAPI (or local Ollama fallback). Passing results are recorded as SHA-256-pinned attestations under `security/attestations/<id>.json` — if even 1 byte changes in a skill, its attestation is automatically invalidated.
4. **Layer 3 — Deterministic Index + Ed25519 Signature:** `scripts/build_index.py` packs deterministic `dist/<id>.tar.gz` (`mtime=0`, `uid=0`, `gid=0`), records per-file SHA-256 hashes (`schema: 2`) and monotonic `sequence`, and signs `index.json` → `index.json.sig` via Ed25519. `zap skill` verifies **signature + anti-rollback + archive SHA-256 + per-file SHA-256** before activating.

> [!IMPORTANT]
> Automated scanning dramatically reduces risk, but cannot guarantee 100% immunity against subtle natural-language prompt injections. Always review `SKILL.md` and diffs before installing or updating skills.

## Usage with `zap`

```sh
zap skill sync                              # Sync & verify Ed25519-signed schema-v2 index
zap skill search react                      # Search mirrored skills + [caps:...] badges
zap skill info frontend-design              # Inspect source, license, caps & SHA-256
zap skill install frontend-design           # Verify SHA-256, scan, review & symlink
zap skill targets                           # Show auto-detected popular agent harnesses
zap skill link [id] [--target=codex,claude] # Adapt installed skills to new harnesses
zap skill unlink <id> --target=codex        # Cleanly remove zap-managed symlinks
zap skill list                              # List installed skills & active targets
zap skill scan frontend-design              # Re-run static + SkillSpector audit locally
zap skill update                            # Check mirror SHA-256 changes & diff-update
zap skill rollback frontend-design          # Swap back to previous .bak version
zap skill remove frontend-design            # Remove skill & zap-managed symlinks
```

Supported adaptive harnesses (`--target=auto` auto-detects installed tools, or pass names / `all` / `path:/abs/dir`):
`agents`, `antigravity` (`agy`), `gemini`, `opencode`, `claude`, `codex`, `cursor`, `windsurf`, `cline`, `roo`, `copilot`, `goose`, `amp`, `factory` (`droid`), `kiro`, `trae`, `qwen`, `continue`.

## Upstream Sources & Attribution

All mirrored third-party skills are sourced exclusively from reputable, official open-source repositories with permissive licenses preserved inside each skill (`LICENSE` / `skill.meta.json`):

- [Luxion-AI/zap-skills](https://github.com/Luxion-AI/zap-skills)
- [android/skills](https://github.com/android/skills)
- [anthropics/skills](https://github.com/anthropics/skills)
- [cloudflare/skills](https://github.com/cloudflare/skills)
- [expo/skills](https://github.com/expo/skills)
- [obra/superpowers](https://github.com/obra/superpowers)
- [supabase/agent-skills](https://github.com/supabase/agent-skills)
- [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills)

## Skill Catalog (51 Skills)

| # | Skill ID | Ver | Upstream Source | License | Caps | Scan Status | SHA-256 | Description |
|---:|---|---|---|---|---|---|---|---|
| 1 | **`algorithmic-art`** | 1.0.0 | [anthropics/skills](https://github.com/anthropics/skills/tree/719bc4d77075/skills/algorithmic-art) | Apache-2.0 | `ro` | `verified` (25) | `3a86964c2250` | Creating algorithmic art using p5.js with seeded randomness and interactive parameter exploration. Use... |
| 2 | **`android-adaptive`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/jetpack-compose/adaptive) | Apache-2.0 | `ro` | `verified` (0) | `f34f812b876d` | Instructions to make or update an app's UI so that it adapts to different |
| 3 | **`android-agp-9-upgrade`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/build-system/agp/agp-9-upgrade) | Apache-2.0 | `ro` | `verified` (20) | `eab09c7270d3` | Upgrades, or migrates, an Android project to use Android Gradle Plugin |
| 4 | **`android-navigation-event`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/navigation/navigation-event) | Apache-2.0 | `ro` | `verified` (7) | `9a5dea0bc738` | Intercept back gestures and run Predictive Back animations using the |
| 5 | **`android-xml-to-compose`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/jetpack-compose/migration/migrate-xml-views-to-jetpack-compose) | Apache-2.0 | `ro` | `verified` (25) | `9f2361185329` | Provides a structured workflow for migrating an Android XML View to Jetpack |
| 6 | **`anr-audit-and-fix`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/performance/anr-audit-and-fix) | Apache-2.0 | `ro` | `verified` (0) | `71f6f893e6b2` | Audits Android codebases for ANR risks and diagnoses ANR stack dumps. |
| 7 | **`brand-guidelines`** | 1.0.0 | [anthropics/skills](https://github.com/anthropics/skills/tree/719bc4d77075/skills/brand-guidelines) | Apache-2.0 | `ro` | `verified` (0) | `c6a58041bae0` | Applies Anthropic's official brand colors and typography to any sort of artifact that may benefit from... |
| 8 | **`cf-cli`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/cf-cli) | Apache-2.0 | `ro` | `verified` (22) | `7e6f72159363` | Cloudflare's official cf CLI (1.0, generally available) — the recommended default CLI for all new and... |
| 9 | **`cloudflare-app-bootstrap`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/cloudflare-app-bootstrap) | Apache-2.0 | `ro` | `verified` (0) | `c5fbb06ec664` | Get a Cloudflare Workers app to a working local request by connecting its bindings, secrets, and initi... |
| 10 | **`cloudflare-one`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/cloudflare-one) | Apache-2.0 | `ro` | `verified` (8) | `49fb2bde5bb1` | Design, configure, troubleshoot, or review Cloudflare One Zero Trust and SASE deployments. Use cloudfl... |
| 11 | **`compose-m2-to-m3`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/jetpack-compose/migration/compose-m2-to-m3-migration) | Apache-2.0 | `ro` | `verified` (7) | `9533bd856b9d` | Migrates Android Jetpack Compose code, themes, tokens, and UI components |
| 12 | **`composition-patterns`** | 1.0.0 | [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills/tree/18e8440f8e9e/skills/composition-patterns) | MIT | `ro` | `verified` (20) | `9cc2dfb7714b` |  |
| 13 | **`dispatching-parallel-agents`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/dispatching-parallel-agents) | MIT | `ro` | `verified` (0) | `0869f6c78a54` | Use when facing 2+ independent tasks that can be worked on without shared state or sequential dependen... |
| 14 | **`durable-objects`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/durable-objects) | Apache-2.0 | `ro` | `verified` (0) | `504a8d89a9c5` | Build, debug, or review Cloudflare Durable Objects code for persistent state and coordination. |
| 15 | **`eas-hosting`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/eas-hosting) | MIT | `ro` | `verified` (22) | `4d83c7c92aae` | Deploy Expo websites and Expo Router API routes to EAS Hosting - export the web bundle, deploy to prod... |
| 16 | **`eas-update-insights`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/eas-update-insights) | MIT | `ro` | `verified` (12) | `19944f653b39` | Check the health of published EAS Update: crash rates, install/launch counts, unique users, payload si... |
| 17 | **`executing-plans`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/executing-plans) | MIT | `ro` | `verified` (17) | `ea6f75089bb9` | Use when executing an implementation plan in the current session as the implementer yourself — your hu... |
| 18 | **`expo-animation`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-animation) | MIT | `ro` | `verified` (12) | `858a6e11f5b7` | Build animations in React Native and Expo, making the decisions in the order that determines whether t... |
| 19 | **`expo-app-clip`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-app-clip) | MIT | `ro` | `verified` (25) | `6b810adf027e` | Add an iOS App Clip target to an Expo app. Use when the user mentions App Clip, AASA, apple-app-site-a... |
| 20 | **`expo-design-system`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-design-system) | MIT | `ro` | `verified` (0) | `10c73b10ccfb` | Create or extend an Expo app's theme, design tokens, and reusable component conventions. Use for incon... |
| 21 | **`expo-dev-client`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-dev-client) | MIT | `ro` | `verified` (12) | `0b6b615c90ef` | Build and distribute Expo development clients locally or via TestFlight for internal testing. For prod... |
| 22 | **`expo-dom`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-dom) | MIT | `ro` | `verified` (0) | `a8deb331bb37` | Use Expo DOM components to run web code in a webview on native and as-is on web. Migrate web code to n... |
| 23 | **`expo-module`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-module) | MIT | `ro` | `verified` (23) | `90f0bc2f2610` | Guide for creating and writing Expo native modules and views using the Expo Modules API (Swift, Kotlin... |
| 24 | **`expo-native-ui`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-native-ui) | MIT | `ro` | `verified` (19) | `0adb0159be7a` | Build beautiful, native-feeling Expo screens. Covers Apple HIG styling, semantic colors, native contro... |
| 25 | **`expo-overview`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-overview) | MIT | `ro` | `verified` (12) | `7fe961cb5640` | Entry point for Expo and EAS tasks. Load first when the request mentions Expo, EAS, Expo Go, or an exp... |
| 26 | **`expo-project-structure`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-project-structure) | MIT | `ro` | `verified` (0) | `87fee4fee9b3` | Folder structure for a new Expo app. Use when scaffolding or laying out a new Expo project with Expo R... |
| 27 | **`expo-router`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-router) | MIT | `ro` | `verified` (7) | `0794ce72748a` | Navigation and routing for Expo Router. Covers file-based routes, groups and dynamic routes, folder or... |
| 28 | **`expo-ui`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-ui) | MIT | `ro` | `verified` (12) | `bde341c050c0` | Build native UI with the @expo/ui package: real SwiftUI on iOS and Jetpack Compose on Android. Default... |
| 29 | **`expo-upgrade`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-upgrade) | MIT | `ro` | `verified` (12) | `3ce9c90846d9` | Guidelines for upgrading Expo SDK versions and fixing dependency issues |
| 30 | **`expo-web-to-native`** | 1.0.0 | [expo/skills](https://github.com/expo/skills/tree/759923e0f388/plugins/expo/skills/expo-web-to-native) | MIT | `ro` | `verified` (12) | `bebef507ff9d` | Migrate an existing web React app to a native iOS/Android app with Expo. Use when the user wants to tu... |
| 31 | **`frameworks-on-cloudflare`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/frameworks-on-cloudflare) | Apache-2.0 | `ro` | `verified` (8) | `6ca4a92daab5` | Build, migrate, and deploy web-framework applications on Cloudflare Workers. Use when a framework proj... |
| 32 | **`frontend-design`** | 1.0.0 | [anthropics/skills](https://github.com/anthropics/skills/tree/719bc4d77075/skills/frontend-design) | Apache-2.0 | `ro` | `verified` (13) | `f9559e9ec0fc` | Guidance for distinctive, intentional visual design when building new UI or reshaping an existing one.... |
| 33 | **`gateway-workers`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/gateway-workers) | Apache-2.0 | `ro` | `verified` (0) | `022cd7ac11b2` | Build, debug, or review Cloudflare Workers invoked by the Forward action in Gateway HTTP policies, inc... |
| 34 | **`internal-comms`** | 1.0.0 | [anthropics/skills](https://github.com/anthropics/skills/tree/719bc4d77075/skills/internal-comms) | Apache-2.0 | `ro` | `verified` (0) | `2f362d1c4e26` | A set of resources to help me write all kinds of internal communications, using the formats that my co... |
| 35 | **`jetpack-compose-performance`** | 1.0.0 | [android/skills](https://github.com/android/skills/tree/c3391a1fd074/jetpack-compose/jetpack-compose-performance) | Apache-2.0 | `ro` | `verified` (0) | `836a9dd93a22` | Diagnose and optimize Android Jetpack Compose UI code. Use this skill |
| 36 | **`nextjs-on-cloudflare`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/nextjs-on-cloudflare) | Apache-2.0 | `ro` | `verified` (20) | `a34eca1268d5` | Build, migrate, and deploy Next.js apps on Cloudflare Workers with vinext. Use when starting a Next.js... |
| 37 | **`pdf`** | 1.0.0 | [anthropics/skills](https://github.com/anthropics/skills/tree/719bc4d77075/skills/pdf) | Apache-2.0 | `write` | `verified` (7) | `646f60b18c61` | Use this skill whenever the user wants to do anything with PDF files. This includes reading or extract... |
| 38 | **`react-view-transitions`** | 1.0.0 | [vercel-labs/agent-skills](https://github.com/vercel-labs/agent-skills/tree/18e8440f8e9e/skills/react-view-transitions) | MIT | `ro` | `verified` (7) | `8b40ae447b24` | Guide for implementing smooth, native-feeling animations using React's View Transition API (`<ViewTran... |
| 39 | **`receiving-code-review`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/receiving-code-review) | MIT | `ro` | `verified` (0) | `2664c0289c6d` | Use when receiving code review feedback, before implementing suggestions, especially if feedback seems... |
| 40 | **`requesting-code-review`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/requesting-code-review) | MIT | `ro` | `verified` (7) | `9ec10df55cb7` | Use when completing tasks, implementing major features, or before merging to verify work meets require... |
| 41 | **`supabase-postgres-best-practices`** | 1.1.1 | [supabase/agent-skills](https://github.com/supabase/agent-skills/tree/c9be0e931b79/skills/supabase-postgres-best-practices) | MIT | `ro` | `verified` (0) | `8d678474975c` | Postgres best practices maintained by Supabase, for Postgres running anywhere. Load this skill BEFORE... |
| 42 | **`test-driven-development`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/test-driven-development) | MIT | `ro` | `verified` (0) | `9a05cc45a10f` | Use when implementing any feature or bugfix, before writing implementation code |
| 43 | **`using-git-worktrees`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/using-git-worktrees) | MIT | `ro` | `verified` (11) | `acc31b9d6296` | Use when starting feature work that needs isolation from current workspace or before executing impleme... |
| 44 | **`verification-before-completion`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/verification-before-completion) | MIT | `ro` | `verified` (7) | `27a0940ba23d` | Use when about to claim work is complete, fixed, or passing, before committing or creating PRs - requi... |
| 45 | **`web-perf`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/web-perf) | Apache-2.0 | `ro` | `verified` (0) | `9bede7a3cc41` | Audit, diagnose, or optimize website loading and interaction performance, Core Web Vitals, and Lightho... |
| 46 | **`workers-best-practices`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/workers-best-practices) | Apache-2.0 | `ro` | `verified` (10) | `656a18b64229` | Cloudflare Workers best practices for production applications. Use when writing, reviewing, or configu... |
| 47 | **`workers-development`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/workers-development) | Apache-2.0 | `ro` | `verified` (0) | `d30c7fee0026` | Run, inspect, and debug Cloudflare Workers during local development with cf dev, wrangler dev, or the... |
| 48 | **`workers-profiling`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/workers-profiling) | Apache-2.0 | `ro` | `verified` (0) | `f740dd21d525` | Profile or debug CPU usage and memory allocation in deployed Cloudflare Workers and Durable Objects. T... |
| 49 | **`wrangler`** | 1.0.0 | [cloudflare/skills](https://github.com/cloudflare/skills/tree/632f781b4a1f/skills/wrangler) | Apache-2.0 | `ro` | `verified` (8) | `ccbb0754a38b` | Run or troubleshoot Wrangler CLI commands in existing projects that still have a wrangler.jsonc, wrang... |
| 50 | **`writing-plans`** | 1.0.0 | [obra/superpowers](https://github.com/obra/superpowers/tree/522986dabe61/skills/writing-plans) | MIT | `ro` | `verified` (0) | `c0cbc28b1f04` | Use when you have a spec or requirements for a multi-step task, before touching code |
| 51 | **`zap-arch-ops`** | 1.0.0 | [Luxion-AI/zap-skills](https://github.com/Luxion-AI/zap-skills) | MIT | `shell` | `verified` (5) | `601561e1ca98` | Safely operate zap (zap-next) on Arch Linux / CachyOS for searching, installing, auditing, checking Ar... |

## Adding a Skill

```sh
python3 scripts/new_skill.py my-skill --description "Short trigger summary" --read-only
python3 security/scripts/run_pipeline.py --target skills/my-skill
python3 scripts/build_index.py --results-json .ci/pipeline.json
python3 scripts/update_readme.py
```

Licensed under the **MIT License** (`Luxion-AI`) for original mirror tooling & `zap-arch-ops`; mirrored skills retain their respective upstream open-source licenses linked above.
