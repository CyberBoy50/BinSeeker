# BinSeeker

**A lightweight, dependency-free Android APK reverse-engineering CLI — pure Python 3.12, stdlib only, no paid engine, no MCP stack.**

Give it an APK and it decodes the binary `AndroidManifest.xml` with a small pure-Python binary-AXML decoder, extracts strings from `classes.dex`, hunts hardcoded secrets / URLs / API keys, lists native `.so` libraries and architectures, detects tracker/SDK packages, and flags risky manifest settings (debuggable, allowBackup, cleartext traffic, exported components) — then writes a JSON or text report with a deterministic risk score.

## Inspired by / upgrade of

**rea (Reverse Engineer Anything) by morluto — https://github.com/morluto/rea** (MIT, TypeScript, 477,253 stars): one MCP server + CLI letting an AI agent inspect native binaries, JS/Electron apps, .NET assemblies, Android apps, firmware and websites, with deep analysis plugging into paid decompilers (IDA/Hopper). Huge and heavy; deep analysis needs a commercial decompiler licence.

BinSeeker is the lightweight APK-focused slice of that idea, written from scratch in pure Python. **No rea code was read, copied, or reused** — only the public README was read to understand what rea does. The upgrade is the trade-off in the other direction:

| | rea | BinSeeker |
|---|---|---|
| Install | Node/npm, MCP server registration, agent setup | One Python file, stdlib only, nothing to install |
| Targets | Native binaries, JS/Electron, .NET, Android, firmware, websites | Android APKs only (the RE-focused slice) |
| Deep analysis | IDA / Hopper / Ghidra / Kuna (paid licences for IDA/Hopper) | None — static analysis only, no paid engine, no licence |
| Manifest decoding | Via the agent's tooling | Built-in pure-Python binary-AXML decoder (works without `aapt`) |
| Output | Agent tool results | JSON + text report with risk score |

What BinSeeker gives up, stated plainly: it cannot decompile Java/Kotlin (no jadx/Ghidra), cannot follow control flow, and does no runtime/dynamic analysis. See [Remaining limits](#remaining-limits).

## What it does

| Part | Detail |
|---|---|
| **Binary AXML decoder** | Pure-Python decoder for `AndroidManifest.xml` (UTF-16 and UTF-8 string pools, resource-map skipping, namespace handling, typed attribute values: string/int/hex/bool/float/reference). `aapt` is used only as a fallback if the decoder fails, and only if it happens to be installed — the tool works without it. |
| **Manifest report** | Package, versionCode/versionName, min/target SDK, permissions (dangerous ones flagged), exported activities/services/receivers/providers with intent filters (actions, categories, data). A component with an intent filter but no `android:exported` is reported as implicitly exported, per Android rules. |
| **Dex strings** | Printable ASCII + UTF-16LE strings from every `classes*.dex`. |
| **Secrets** | Pattern checks (AWS keys, Google API keys, Slack tokens/webhooks, JWTs, private keys, Firebase URLs, hardcoded password/API-key/secret assignments, URLs with credentials) plus Shannon-entropy checks on long high-entropy strings. |
| **Native libs** | `.so` files under `lib/<abi>/` with architectures. |
| **Trackers / SDKs** | Detection by known package-name prefixes (Google Mobile Ads, Firebase, Facebook SDK, AppsFlyer, Adjust, Amplitude, Mixpanel, OneSignal, Branch, Sentry, and more). |
| **Risk score** | Deterministic 0–100 score (debuggable +25, dangerous permissions, exported components, high-severity secrets, cleartext, old targetSdk, trackers) with human-readable reasons. |
| **Reports** | Text (default) or JSON (`--json`), optional `--output` file. |

## Install

No dependencies. Python 3.12+ only:

```bash
git clone https://github.com/CyberBoy50/BinSeeker.git
cd BinSeeker
python --version   # 3.12+
```

## Usage

```bash
# Analyze an APK (text report)
python binseeker.py app.apk

# JSON report, written to a file
python binseeker.py app.apk --json --output report.json

# Build the deliberately-vulnerable test APK and scan it
python binseeker.py --make-fixture fixtures/vuln-test.apk
python binseeker.py fixtures/vuln-test.apk
```

Example output (fixture APK):

```
[Manifest]  (source: binary-axml)
  package:        com.example.vulnapp
  version:        1.0 (code 1)
  minSdk:         21   targetSdk: 28
  debuggable:     True
  allowBackup:    True
  cleartext:      True
[Permissions] 4 total, 3 dangerous
[Components] 4 exported
[Secrets] 9 finding(s)   — AWS key, Google API key, JWT, hardcoded password...
[Trackers / SDKs] 2 detected — Facebook SDK, Google Mobile Ads
[Risk] Critical (91/100)
```

Exit codes: 0 ok, 1 error (file not found, not an APK, no manifest, undecodable manifest and no `aapt` fallback).

## Tests

```bash
python -m unittest test_binseeker -v
# Ran 58 tests — OK (58 passed, 0 failed)
```

Coverage: AXML writer→parser round-trip, typed values, namespaced attributes, manifest fields, dangerous-permission flagging, explicit vs implicit exported components, intent filters, ASCII + UTF-16LE string extraction, every secret pattern, entropy checks, full fixture end-to-end (package/SDK/permissions/flags/components/secrets/URLs/emails/native libs/trackers/signature/risk), text + JSON reports, edge cases (not a ZIP, missing file, no manifest, manifest-only APK, clean APK → Low risk), and the CLI (`--json`, `--output`, `--make-fixture`, `--version`, missing APK → exit 1).

Two bugs were found and fixed during the run (not hidden): the string-pool header fields sit *before* the offsets block (headerSize 28 covers them) and the start-element field offsets were off by 8 bytes; the Google API key test string was one character short of the real 39-character format.

## Relationship to APKSeeker

BinSeeker plugs into the same APK static-analysis lane as APKSeeker but is not a copy of it: APKSeeker is the broad APK scanner (network security config, deep-link analysis, full permission audit). BinSeeker is the RE-focused slice — manifest decoding + dex strings + native libs + secrets, framed as reverse engineering — and it is a standalone single file with its own AXML decoder/writer written for this project.

## Remaining limits

- **Static analysis only.** No Java/Kotlin decompilation (no jadx/Ghidra), no control-flow or data-flow analysis, no runtime/dynamic analysis, no Frida/instrumentation.
- **Strings ≠ proof.** Dex string extraction finds what is *stored*, not what is *used*: secrets may be dead strings, and obfuscated/encrypted strings (DexGuard, string encryption) are invisible to it.
- **Secrets are heuristic.** Pattern + entropy checks produce false positives (e.g. a JWT is also flagged as a high-entropy string; test/example keys match real-key patterns). Every finding needs human confirmation.
- **Manifest decoding is best-effort on odd files.** The decoder handles standard binary AXML; heavily obfuscated or non-standard manifests fall back to `aapt` only if it is installed, otherwise the run fails with an error.
- **Tracker list is a fixed prefix table.** New or renamed SDKs are missed; detection is by package-name prefix in strings/components, not by behaviour.
- **No signature verification.** It reports whether signature files exist in `META-INF/`, it does not verify them.
- **Risk score is a heuristic**, not a vulnerability verdict — a debuggable flag plus secrets scores Critical, but only a human (or a decompiler) can confirm exploitability.

## Disclaimer

AUTHORIZED USE ONLY — only test systems you own or have written permission to test. The operator alone is responsible.

This tool was built for ethical, authorized security testing only. Only test systems, code, and data you own or have explicit written permission to test — testing anything else may be illegal (for example, PECA 2016 in Pakistan).

## License

MIT — see `LICENSE`. rea is MIT-licensed by morluto; BinSeeker is an original implementation by Jahanzaib Yousaf, 2026.
