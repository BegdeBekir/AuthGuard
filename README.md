<div align="center">

# WriteProof

**Access-control testing for state-changing requests — verified by reading the resource back, not by comparing responses.**

[![build](https://github.com/BegdeBekir/WriteProof/actions/workflows/build.yml/badge.svg)](https://github.com/BegdeBekir/WriteProof/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/BegdeBekir/WriteProof?label=release&color=orange)](https://github.com/BegdeBekir/WriteProof/releases/latest)
![Burp Suite](https://img.shields.io/badge/Burp%20Suite-Montoya%20API-FF6633)
![Java](https://img.shields.io/badge/Java-17%2B-007396)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

[Features](#features) · [How it works](#how-it-works) · [Installation](#installation) · [Usage](#usage) · [Reported issues](#reported-issues) · [Build](#building-from-source)

</div>

---

WriteProof tests whether an attacker can perform a **state-changing request** (POST / PUT / PATCH / DELETE)
that they should not be allowed to. Instead of comparing the attacker's response with the owner's, it **reads the
resource back as the owner** and checks whether it actually changed. That is the only reliable signal for a write:
a server can answer **403 Forbidden while still applying the change**, and it can answer **200 OK while ignoring
it**. WriteProof reports the first as a confirmed finding and the second as a non-issue.

## Features

- **Read-back verification**: a unique marker is written and the resource is read back as the owner, so every finding is proven, not inferred from a status code.
- **Control step**: WriteProof first proves, with the owner's own credentials, that the marker is visible in the read-back; if it is not, the endpoint is reported **UNVERIFIABLE** rather than guessed.
- **The two verdicts response-diffing misses**: **APPLIED DESPITE ERROR** (the change took effect behind a 4xx/redirect) and **NOT APPLIED (2xx response)** (the server answered 200 but changed nothing).
- **Several attacker identities in one pass** (header overrides + regex rewrite rules, `[name]` blocks) and an optional **no-credentials** variant.
- **Automatic read-back pairing** (same path for PUT/PATCH/DELETE, the collection or `Location` for POST), with a context-menu override to pin an exact read-back request.
- **Burp Scanner integration** (Professional): once an attacker identity is set, active scans run WriteProof on the POST / PUT / PATCH requests they audit, and Burp schedules the work, de-duplicates and manages the issues. The scanner never runs DELETE tests.
- **Safe by default**: nothing is sent until you choose the context-menu action or start an active scan with an identity configured; DELETE tests run only from the context menu and only after an explicit confirmation; the original value is restored after each test; request delay control.
- Results table with full evidence (control write, control read-back, attacker write, owner read-back), Burp scanner issues for confirmed findings, HTML / Markdown report export, results saved in the project.

## Compared with similar extensions

Autorize, Auth Analyzer, AuthMatrix, Permitter and Multi Session Replay replay traffic with another session and **compare the responses**. That is the right test for reads, but for state-changing requests the response is not a reliable signal. WriteProof is built only for writes:

- It **reads the resource back as the owner** and decides from whether it actually changed, so it reports the two cases response-diffing gets wrong: a write **applied behind a 403**, and a write **ignored behind a 200**.
- It **proves the read-back works first** (the control) and reports **UNVERIFIABLE** instead of a false positive when it cannot.
- It **restores** the original value and gates **DELETE** behind an explicit confirmation, so it is safe to run on real applications.

## How it works

1. Pick a state-changing request and choose **WriteProof: test this write**.
2. WriteProof writes a marker as the **owner** and reads the resource back to prove the marker is visible (the control).
3. It replays the write with each **attacker identity** and reads the resource back **as the owner**.

| Verdict | Meaning |
|---|---|
| **APPLIED** | The attacker changed the resource and got a 2xx response. |
| **APPLIED DESPITE ERROR** | The attacker changed the resource although the server answered 4xx / redirected to login. |
| **NOT APPLIED (2xx response)** | The server answered 2xx but the resource did not change (a response-only check would misreport this). |
| **NOT APPLIED** | The write was rejected and nothing changed. |
| **UNVERIFIABLE** | The read-back could not prove or disprove the change. |

## Installation

### Prebuilt JAR (recommended)

1. Download **`WriteProof.jar`** from the [latest release](https://github.com/BegdeBekir/WriteProof/releases/latest).
2. In Burp Suite open **Extensions → Installed → Add**.
3. Set **Extension type** to **Java**, select the downloaded JAR and click **Next**.
4. The extension loads without errors and a **WriteProof** tab appears in Burp's main window.

### Requirements

- Burp Suite **Professional** or **Community Edition**, a recent release with the Montoya API (2025.x or newer recommended).
- No extra libraries — the JAR is self-contained. Burp's bundled Java runtime is used.

## Usage

1. Log in as the **owner** in your browser (proxied through Burp) and use the app so the write you want to test appears in Proxy.
2. In another session, obtain the **attacker's** `Cookie` / `Authorization` header. Open the **WriteProof** tab, paste it into *Attacker identities* (one block per identity; start each with a `[name]` line to test several), and **Save settings**.
3. Right-click the write request anywhere in Burp → **WriteProof: test this write**.
4. Red rows are confirmed findings. Open the evidence tabs to see the control and the read-back that prove the change.
5. To test DELETE, tick **I allow DELETE tests to remove test data** first. To force a specific read-back, right-click the GET that returns the resource → **WriteProof: use this as the read-back**.

## Settings

- **Attacker identities** — header overrides that replace the owner's, one block per identity; a `[name]` line starts a new identity; a `regex => replacement` line rewrites the raw request (e.g. a tenant id).
- **Read-back URL / path** — optional; pin the exact request WriteProof should GET to read the resource back.
- **Headers removed for the no-credentials test** — stripped to build the unauthenticated variant.
- **Also test with no credentials**, **Restore the original value afterwards**, **Report confirmed findings as Burp issues**, **I allow DELETE tests to remove test data**, **Delay between requests (ms)**.

Scanner issues need Burp Suite Professional; everything else works in Community.

Settings are stored with Burp's extension preferences and survive restarts.

## Reported issues

Broken access control on a state-changing request (High) — a confirmed, read-back-verified write by an identity that should not be allowed, including writes applied behind an error response.

Every issue includes a full description, remediation advice and highlighted request/response evidence.

## Burp Professional vs Community

| Capability | Professional | Community |
|---|:---:|:---:|
| WriteProof tab and context-menu actions | ✅ | ✅ |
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
compiles, runs the self-tests and writes `build/WriteProof.jar`.

```bash
git clone https://github.com/BegdeBekir/WriteProof.git
cd WriteProof
./build.sh          # Linux, macOS, Git Bash
```

```powershell
.\build.ps1         # Windows PowerShell
```

### Maven / IntelliJ IDEA

The repository is a standard Maven project (`pom.xml`), so it opens directly in **IntelliJ IDEA**, Eclipse or VS Code:
*File → Open →* select the cloned folder. The Montoya API is a `provided` dependency — compiled against, never bundled.

```bash
mvn package         # compiles, runs the self-tests, writes target/WriteProof.jar
mvn package -DskipTests
```

The Java package is `io.github.begdebekir.burp.writeproof` (reverse-DNS of the author's GitHub Pages domain), so it never clashes with
other extensions loaded in the same Burp instance.

The detection logic lives in plain Java classes that are covered by `src/test/java/.../SelfTest.java`; the same tests run in
[GitHub Actions](https://github.com/BegdeBekir/WriteProof/actions) on every push.

### Project layout

```
src/main/java/io/github/begdebekir/burp/writeproof/    extension + detection logic
src/main/java/io/github/begdebekir/burp/common/   shared helpers (results table, issues, HTTP, similarity, JSON)
src/test/java/                               dependency-free self-tests
pom.xml                                      Maven build (IDE import, `mvn package`)
build.sh / build.ps1                         one-command build without Maven
```

## Part of the Burp extension arsenal

| Extension | What it does |
|---|---|
| **WriteProof** (this one) | Verify broken access control on writes (POST/PUT/PATCH/DELETE) by reading the resource back |
| [SessionLifecycle](https://github.com/BegdeBekir/SessionLifecycle) | Verify sessions/tokens die on logout, password change, expiry, fixation and refresh reuse |
| [ScopeMatrix](https://github.com/BegdeBekir/ScopeMatrix) | Test if an API enforces OAuth token scope, audience, client and expiry (token × endpoint) |
| [ForbiddenMapper](https://github.com/BegdeBekir/ForbiddenMapper) | Map the content behind a 401/403 and find children where access control is not enforced |
| [InputTrail](https://github.com/BegdeBekir/InputTrail) | Map where an input resurfaces across the app: stored XSS and CSV injection sinks |
| [TemplateTrap](https://github.com/BegdeBekir/TemplateTrap) | SSTI detection and template-engine fingerprinting |
| [SSRF-Pivot](https://github.com/BegdeBekir/SSRF-Pivot) | Map what a confirmed SSRF can reach and test whether its URL filter is consistent |
| [PropertyScope](https://github.com/BegdeBekir/PropertyScope) | Find over-exposed and mass-assignable JSON object properties (OWASP API3:2023) |
| [ResetPoison](https://github.com/BegdeBekir/ResetPoison) | Prove password-reset link poisoning with Burp Collaborator, one host input at a time |
| [CacheKey-Mapper](https://github.com/BegdeBekir/CacheKey-Mapper) | Map what a web cache keys on: params, query, path case, slash, Host port, headers, TTL |
| [RaceForge](https://github.com/BegdeBekir/RaceForge) | Find race candidates, confirm races by state read-back, test attempt-limit bypass races |
| [GraphQL-AccessMatrix](https://github.com/BegdeBekir/GraphQL-AccessMatrix) | Role-based access-control matrix for GraphQL operations, fields and Relay objects |
| [ChunkHunter](https://github.com/BegdeBekir/ChunkHunter) | Find and read the SPA JavaScript chunks your browser never loaded (webpack, Vite, Next.js) |
| [TakeoverWatch](https://github.com/BegdeBekir/TakeoverWatch) | Subdomain takeover detection (CNAME + fingerprints) |
| [UploadExposure](https://github.com/BegdeBekir/UploadExposure) | Audit stored uploads: access control, predictable names, headers, EXIF, signed URLs |

## Legal disclaimer

This tool is intended **only for authorised security testing** — penetration tests, bug bounty programmes within their scope, CTFs and
your own applications. Sending attack traffic to systems you do not have explicit permission to test is illegal in most countries.
The author accepts no liability for misuse or damage caused by this software.

## License

[MIT](LICENSE) © Bekir Begde
