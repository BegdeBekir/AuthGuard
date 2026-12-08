<div align="center">

# AuthGuard

**Automatic access-control & IDOR testing — replay every request as a low-privileged and an anonymous user.**

[![build](https://github.com/BegdeBekir/AuthGuard/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/AuthGuard/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/AuthGuard?label=release&color=orange)](https://github.com/BegdeBekir/AuthGuard/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

AuthGuard watches the traffic of your **high-privileged session** and silently replays every request with the
cookies / headers of a **low-privileged user** (and optionally with no credentials at all). It then compares the responses with a
noise-tolerant similarity engine and tells you which endpoints are **BYPASSED**, **SUSPICIOUS** or **ENFORCED**. It is the fastest way
to find IDOR / BOLA and missing-authorization bugs across a whole application while you simply browse it.

## Features

- **Passive-to-active replay** of Proxy traffic (and optionally Repeater) with the low-privilege identity — no manual work.
- **Header replacement** (`Cookie: …`, `Authorization: Bearer …`, any header) plus **regex rewrite rules** for IDs in paths, bodies or CSRF tokens.
- **Unauthenticated variant**: strips a configurable list of auth headers to catch endpoints that need no login at all.
- **Smart verdicts**: token-based similarity that ignores timestamps, CSRF tokens and other volatile values; an optional *enforced* regex (e.g. `Access denied|login`) marks blocked responses.
- **Three-pane comparison**: *Original*, *Low-priv* and *Unauth* request/response viewers for each row.
- **Noise control**: in-scope only, skip static files, ignore methods (e.g. `OPTIONS`), test each endpoint once.
- **Burp issues** for confirmed bypasses (Pro), colour-coded results, CSV export, Send to Repeater / Organizer.
- All settings are **persisted** across Burp restarts.
- **Privileged data markers** (new in 1.2): list values only the privileged user may see (an admin e-mail, another tenant's name, an API-key prefix). If a replay leaks one of them it is **BYPASSED** even when the page looks completely different.
- **Several roles at once** (new in 1.3): put `[user]`, `[support]`, `[other-tenant]` … sections in the identity box, each with its own headers and rewrite rules. Every request is replayed once per role; the verdict column names the roles that got through (e.g. `BYPASSED (support) · ENFORCED (user)`) and each role gets its own viewer tab.
- **Reports & saved results** (new in 1.3): *Export report…* (HTML / Markdown with evidence) and results that survive a Burp restart.
- **Access matrix** (new in 1.4): *Access matrix…* writes the classic endpoint × role grid (HTML, Markdown or CSV) — one column per configured role plus *Unauthenticated*, each cell BYPASSED / SUSPICIOUS / ENFORCED. It is built from the saved results, so it also works after a restart, and it is ready to paste into a report.

## Compared with similar extensions

Autorize, Auth Analyzer, AuthMatrix and Multi Session Replay also replay traffic with other sessions. AuthGuard's focus is fewer false verdicts and less set-up:

- **Similarity that ignores volatile values** (timestamps, CSRF tokens, request ids) plus **privileged data markers**, so a bypass is reported even when the page looks different, and a "same length" page is not reported when it is only an error page.
- **Several roles and an unauthenticated variant in one pass**, each role with its own header set *and* its own regex rewrite rules (e.g. a different tenant id per role).
- **Access matrix export** (endpoint × role grid in HTML / Markdown / CSV), scanner issues with evidence, reports and results saved in the Burp project.

## How it works

1. A response arrives in Proxy for an in-scope, non-static request.
2. AuthGuard rebuilds the request with the low-privilege headers and rewrite rules and sends it (and an unauthenticated copy if enabled).
3. Each replay is compared with the original:

| Verdict | Meaning |
|---|---|
| **BYPASSED** | Same status class and ≥ 92 % similar body — the low-privileged user got the same data. |
| **SUSPICIOUS** | Successful status and ≥ 60 % similar — worth a manual look. |
| **ENFORCED** | Different / error status, or the *enforced* regex matched. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`AuthGuard.jar`** from the [latest release](https://github.com/BegdeBekir/AuthGuard/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **AuthGuard** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Log in as the **victim / high-privileged** user in your browser (proxied through Burp).
2. In another browser (or private window) log in as the **attacker / low-privileged** user and copy its `Cookie` / `Authorization` header.
3. Open the **AuthGuard** tab, paste the headers into *Low-privilege identities* (one per line; to test several roles, put each under a `[role-name]` line), click **Save settings** and switch the **AuthGuard is OFF** toggle to **ON**.
4. Browse the application as the high-privileged user. Every request is replayed automatically — watch the table fill up.
5. Red rows are bypasses. Open the *Original* vs *Low-priv* tabs to verify, then *Send to Repeater*.

You can also right-click any request(s) anywhere in Burp → **Test access control with AuthGuard**.

When you are done, click **Access matrix…** to export the endpoint × role overview for your report.

## Settings

| Setting | Description |
|---|---|
| Low-privilege identities (headers) | Headers that replace the originals, e.g. `Cookie: session=…`. For several roles start each block with a `[role-name]` line; a block may also contain its own `regex => replacement` rules. |
| Request rewrite rules | `regex => replacement` applied to the whole request (IDs, tenant names, CSRF tokens) |
| Also test unauthenticated | Send a third copy with the *strip* headers removed |
| Headers removed for unauth test | Default `Cookie, Authorization, X-Api-Key, X-Auth-Token, …` |
| 'Access denied' regex | Response text that means "blocked", e.g. `Access denied|Please log in` |
| Ignore methods | Default `OPTIONS, HEAD` |
| In-scope only / Skip static files / Test each endpoint once / Include Repeater traffic / Report issues | Noise and reporting toggles |

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

| Issue | Severity |
|---|---|
| Broken access control / IDOR (AuthGuard) | High |
| Missing authentication (AuthGuard) | High |

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| AuthGuard tab and context-menu actions | ✅ | ✅ |
| Automatic analysis of Proxy traffic (replays Proxy traffic with the other identities) | ✅ | ✅ |
| Issues in the Dashboard / Target tab | ✅ | — |

Every results table has **Export report…** (an HTML or Markdown report with the request/response evidence of each finding) and *Export CSV*. Results are also saved in the Burp project file and restored when Burp or the extension restarts (Community edition only has temporary projects, so export a report to keep them).

## Security and performance

- **Burp networking only**: every request goes through Burp (upstream proxies, session handling rules and scope apply).
- **No work on Burp's UI or HTTP threads**: network activity runs in background workers that stop when the extension is unloaded.
- **Large projects**: evidence is kept in Burp temporary files, site-map walks are limited to the target scope.
- **Hostile targets**: values from HTTP traffic are never rendered as HTML in the extension's UI, issues or reports.
- **Offline**: no online service is needed; everything ships in the JAR.

## Building from source

Requires a JDK **17 or newer** (`javac`, `jar` on `PATH`). Nothing else: the build script downloads the Montoya API from Maven Central,
compiles, runs the self-tests and writes `build/AuthGuard.jar`.

```bash
git clone https://github.com/BegdeBekir/AuthGuard.git
cd AuthGuard
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/AuthGuard.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.authguard` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/AuthGuard/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/authguard/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| **AuthGuard** (this one) | Autorize-style IDOR / broken access control detection |
| [JWT-Forge](https://github.com/BegdeBekir/JWT-Forge) | JWT editor, cracker and automatic JWT attack scanner |
| [OAuth-Auditor](https://github.com/BegdeBekir/OAuth-Auditor) | OAuth 2.0 / OIDC misconfiguration and redirect_uri bypass tester |
| [ForbiddenBreaker](https://github.com/BegdeBekir/ForbiddenBreaker) | 401 / 403 access-restriction bypass tester |
| [ReflectScope](https://github.com/BegdeBekir/ReflectScope) | Context-aware reflected input & XSS surface mapper |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Hunter](https://github.com/BegdeBekir/SSRF-Hunter) | Out-of-band SSRF & open-redirect detection with Collaborator |
| [ParamPhantom](https://github.com/BegdeBekir/ParamPhantom) | Hidden parameter discovery & mass assignment |
| [HeaderHavoc](https://github.com/BegdeBekir/HeaderHavoc) | CORS misconfiguration & Host header injection scanner |
| [CachePoison-Probe](https://github.com/BegdeBekir/CachePoison-Probe) | Web cache poisoning & web cache deception |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Race condition / TOCTOU tester (single-packet attack) |
| [GraphQL-Auditor](https://github.com/BegdeBekir/GraphQL-Auditor) | GraphQL security testing & schema explorer |
| [SecretSweep](https://github.com/BegdeBekir/SecretSweep) | Secrets, API keys & endpoint discovery in responses |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadBreaker](https://github.com/BegdeBekir/UploadBreaker) | File upload restriction bypass & RCE confirmation |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
