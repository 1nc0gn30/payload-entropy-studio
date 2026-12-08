<div align="center">

# Payload Entropy Studio

Local analysis of web payloads: threat classification, recursive deobfuscation, Shannon entropy profiling, and WAF rule output.

[![CI](https://github.com/1nc0gn30/payload-entropy-studio/actions/workflows/ci.yml/badge.svg)](https://github.com/1nc0gn30/payload-entropy-studio/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981?style=flat-square)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/Python-3.9%2B-38BDF8?style=flat-square)](pyproject.toml)
[![Bind](https://img.shields.io/badge/bind-127.0.0.1%3A8080-6B7280?style=flat-square)](#30-second-quickstart)

</div>

| Runtime | Default bind | Interfaces | Tests |
| :--- | :--- | :--- | :--- |
| Python 3.9+, stdlib only | `127.0.0.1:8080` (`PORT` / `HOST`) | 14 CLI cmds · 12 REST routes · 10 MCP tools | 13 files, `python3 -m pytest -q` |

## 30-Second Quickstart

```bash
git clone https://github.com/1nc0gn30/payload-entropy-studio.git
cd payload-entropy-studio
python3 server.py  # UI + REST API at http://127.0.0.1:8080
```

```bash
python3 -m payload_entropy_studio analyze "%3Cscript%3Ealert(1)%3C/script%3E" --json
python3 -m payload_entropy_studio entropy ./sample.bin -w 64
curl -s -X POST http://127.0.0.1:8080/api/analyze \
  -H 'Content-Type: application/json' -d '{"payload":"<script>alert(1)</script>"}'
```

`npm start` runs the same server; `payload-entropy web` does too. `bin/payload-entropy.js` with no arguments (or `desktop`) opens the Electron shell in `electron/main.cjs`, falling back to the web server when Electron is absent. Anything else is forwarded to the Python CLI.

## How It Works

```mermaid
flowchart LR
    IN["payload: string or file"] --> DE["deobfuscator.py: recursive decode layers"]
    DE --> TA["threat_analyzer.py: signatures, 0-100 score, CWE/ATT&CK"]
    DE --> EE["entropy_engine.py + markov_lsh.py: Shannon entropy, SimHash/MinHash"]
    TA --> WAF["waf_generator.py: ModSecurity, Cloudflare, AWS WAF, Suricata"]
    TA --> OUT["CLI / REST / MCP / UI"]
    EE --> OUT
    WAF --> OUT
```

Entropy classes (`entropy_engine.py`): `< 4.5` `NORMAL_TEXT` · `4.5-5.5` `CODE_SCRIPT` · `5.5-6.8` `OBFUSCATED_DATA` · `6.8-8.0` `HIGH_ENTROPY_PACKED`.

## CLI & API

| Interface | Entry point | Commands / routes |
| :--- | :--- | :--- |
| CLI | `python3 -m payload_entropy_studio` (or `payload-entropy` via `bin/`) | `analyze`, `deobfuscate`, `entropy -w 32`, `waf -t all\|modsecurity\|cloudflare\|aws\|suricata`, `polyglot`, `ast`, `markov -n 2`, `lsh -c OTHER` (aliases `simhash`, `fingerprint`), `shellcode` — all with `--json`, `--no-color` |
| Service | same CLI | `serve --host 127.0.0.1 --port 8080`, `status`, `mcp` (stdio), `doctor` (aliases `diagnostics`, `platform`), `test-self`, `--status`, `--version` |
| REST | `server.py` on `127.0.0.1:8080` | `GET /health`, `/api/health`, `/api/diagnostics`; `POST /api/analyze`, `/api/deobfuscate`, `/api/entropy`, `/api/waf`, `/api/polyglot`, `/api/ast-obfuscation`, `/api/markov`, `/api/lsh`, `/api/shellcode` with `{"payload": "..."}` |
| MCP | `python3 -m payload_entropy_studio mcp` | `payload_analyze`, `payload_deobfuscate`, `payload_entropy`, `payload_waf_rules`, `payload_diagnostics`, `payload_polyglot_audit`, `payload_ast_obfuscation`, `payload_markov_profile`, `payload_lsh_fingerprint`, `payload_detect_shellcode` |

## Testing

```bash
python3 -m pytest -q   # or: npm test
payload-entropy test-self
```

Server tests bind to ephemeral ports. `scripts/verify_ui.py` (`npm run test:ui`) is an optional Playwright harness against a running server (`PAYLOAD_ENTROPY_URL`).

<details>
<summary>Repository tree</summary>

```text
payload-entropy-studio/
├── server.py                      # loopback UI + REST on 127.0.0.1:8080
├── bin/payload-entropy.js         # web / desktop / CLI launcher
├── bin/payload-entropy-studio-tui # terminal view (--json, --benchmark, --frames N)
├── electron/main.cjs              # desktop shell
├── public/                        # browser UI
├── src/payload_entropy_studio/    # cli, threat_analyzer, deobfuscator,
│                                  # entropy_engine, markov_lsh, polyglot_analyzer,
│                                  # ast_obfuscation_detector, waf_generator,
│                                  # ui_server, mcp_server, compat
├── tests/                         # 13 pytest files
├── scripts/verify_ui.py           # optional Playwright UI harness
├── pyproject.toml / package.json
└── LICENSE (MIT)
```

</details>

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Neal Frazier Tech · 1nc0gn30 ([@1nc0gn30](https://github.com/1nc0gn30)) · NullAI Platform.
