# Calvigil — Complete Usage Guide

A comprehensive reference for all commands, flags, configuration, and usage examples including AI-powered analysis.

---

## Table of Contents

- [Installation](#installation)
- [Configuration & Settings](#configuration--settings)
  - [Config File](#config-file)
  - [Environment Variables](#environment-variables)
  - [Setting API Keys](#setting-api-keys)
  - [Viewing Configuration](#viewing-configuration)
  - [All Config Keys](#all-config-keys)
- [Commands Reference](#commands-reference)
  - [scan](#scan)
  - [scan-binary](#scan-binary)
  - [scan-iac](#scan-iac)
  - [scan-image](#scan-image)
  - [scan-license](#scan-license)
  - [push](#push)
  - [config set](#config-set)
  - [config get](#config-get)
  - [version](#version)
- [Scan Examples](#scan-examples)
  - [Basic Dependency Scan (No API Keys Needed)](#1-basic-dependency-scan-no-api-keys-needed)
  - [Verbose Mode](#2-verbose-mode)
  - [JSON Output](#3-json-output)
  - [SARIF Output](#4-sarif-output-for-github-code-scanning--vs-code)
  - [CycloneDX SBOM Output](#5-cyclonedx-sbom-output)
  - [OpenVEX Output](#6-openvex-output)
  - [HTML Report](#7-html-report)
  - [PDF Report](#8-pdf-report)
  - [Filter by Severity](#9-filter-by-severity)
  - [Write to File](#10-write-output-to-file)
  - [AI-Powered Code Analysis](#11-ai-powered-code-analysis)
  - [AI-Only (Skip Dependencies)](#12-ai-only-scan-skip-dependency-checking)
  - [Full Scan (Dependencies + AI)](#13-full-scan-dependencies--ai-code-analysis)
- [Semgrep SAST Engine](#semgrep-sast-engine)
  - [Setup](#setup)
  - [Bundled Rule Packs](#bundled-rule-packs)
  - [Custom Rules](#custom-rules)
  - [Skipping Semgrep](#skipping-semgrep)
- [Standards Support](#standards-support)
  - [PURL (Package URL)](#purl-package-url)
  - [CycloneDX v1.5](#cyclonedx-v15)
  - [OpenVEX v0.2.0](#openvex-v020)
- [Transitive Dependency Scanning](#transitive-dependency-scanning)
  - [How It Works](#how-it-works-1)
  - [Output Indicators](#output-indicators)
  - [Conservative Defaults](#conservative-defaults)
- [AI Use Cases](#ai-use-cases)
  - [Detecting SQL Injection](#detecting-sql-injection)
  - [Finding Hardcoded Secrets](#finding-hardcoded-secrets)
  - [Identifying Command Injection](#identifying-command-injection)
  - [Catching Insecure TLS](#catching-insecure-tls-configuration)
  - [OWASP Top 10 Coverage](#owasp-top-10-coverage)
- [AI Enrichment Layer](#ai-enrichment-layer)
  - [How It Works](#how-it-works)
  - [Enrichment Output Fields](#enrichment-output-fields)
  - [Example Enriched Output](#example-enriched-output)
- [Ollama (Local LLM) Support](#ollama-local-llm-support)
  - [Setup](#ollama-setup)
  - [Provider Selection](#provider-selection)
  - [Configuration](#ollama-configuration)
- [LM Studio Support](#lm-studio-support)
  - [LM Studio Setup](#lm-studio-setup)
  - [LM Studio Configuration](#lm-studio-configuration)
- [Container Image Scanning](#container-image-scanning)
  - [Prerequisites](#prerequisites)
  - [Usage Examples](#image-scanning-examples)
  - [Supported Ecosystems](#image-supported-ecosystems)
- [Binary / SCA Scanning](#binary--sca-scanning)
  - [Supported Binary Types](#supported-binary-types)
  - [Examples](#binary-scanning-examples)
- [IaC Scanning](#iac-scanning-infrastructure-as-code)
  - [Supported IaC Types](#supported-iac-types)
  - [Built-in Rules](#built-in-iac-rules)
  - [Examples](#iac-scanning-examples)
- [Supply Chain Protection](#supply-chain-protection)
  - [Malicious Package Detection](#malicious-package-detection)
  - [Lockfile Integrity Verification](#lockfile-integrity-verification)
  - [Phantom Dependency Detection](#phantom-dependency-detection)
- [Supported Ecosystems & Files](#supported-ecosystems--files)
- [Vulnerability Databases](#vulnerability-databases)
- [Exit Codes](#exit-codes)

---

## Installation

### Install Script

Install the latest macOS or Linux release:

```bash
curl -fsSL https://raw.githubusercontent.com/Calsoft-Pvt-Ltd/calvigil/main/install.sh | sh
```

Pin a known release:

```bash
curl -fsSL https://raw.githubusercontent.com/Calsoft-Pvt-Ltd/calvigil/main/install.sh | sh -s -- --version v6.0.0
```

Install to a directory you control:

```bash
curl -fsSL https://raw.githubusercontent.com/Calsoft-Pvt-Ltd/calvigil/main/install.sh | sh -s -- --bin-dir "$HOME/.local/bin"
```

The installer detects `linux` / `darwin` and `amd64` / `arm64`, downloads the
matching GitHub Release tarball, verifies `checksums-sha256.txt`, and installs
the `calvigil` binary.

### Pre-built Binaries

Download release assets manually from
[GitHub Releases](https://github.com/Calsoft-Pvt-Ltd/calvigil/releases).
Tarballs are named `calvigil-<version>-<os>-<arch>.tar.gz`.

**Linux (amd64) example:**

```bash
curl -Lo calvigil.tar.gz https://github.com/Calsoft-Pvt-Ltd/calvigil/releases/download/v6.0.0/calvigil-v6.0.0-linux-amd64.tar.gz
tar xzf calvigil.tar.gz && sudo mv calvigil /usr/local/bin/
```

> **macOS Gatekeeper:** If you see _"calvigil cannot be opened because Apple cannot verify it"_, remove the quarantine attribute before running:
> ```bash
> xattr -dr com.apple.quarantine ./calvigil
> ```

**Debian / Ubuntu:**
```bash
curl -Lo calvigil.deb https://github.com/Calsoft-Pvt-Ltd/calvigil/releases/download/v6.0.0/calvigil_6.0.0_amd64.deb
sudo dpkg -i calvigil.deb
```

**RHEL / CentOS / Fedora:**
```bash
curl -Lo calvigil.rpm https://github.com/Calsoft-Pvt-Ltd/calvigil/releases/download/v6.0.0/calvigil-6.0.0-1.x86_64.rpm
sudo rpm -i calvigil.rpm
```

**Windows:** Download `calvigil-<version>-windows-amd64.zip` from [Releases](https://github.com/Calsoft-Pvt-Ltd/calvigil/releases), extract, and add to your PATH.

### From Source

```bash
git clone https://github.com/Calsoft-Pvt-Ltd/calvigil.git
cd calvigil
make build
# binary is at ./bin/calvigil
```

### Go Install

```bash
go install github.com/Calsoft-Pvt-Ltd/calvigil@latest
```

---

## Configuration & Settings

### Config File

Configuration is stored in `~/.calvigil.json`:

```json
{
  "openai_model": "gpt-4",
  "ossindex_user": "you@example.com",
  "ollama_url": "http://localhost:11434",
  "ollama_model": "llama3",
  "lmstudio_url": "http://localhost:1234",
  "lmstudio_model": "",
  "enterprise_url": "https://calvigil.example.com"
}
```

### Environment Variables

Environment variables **always take precedence** over config file values:

| Variable | Purpose |
|----------|---------|
| `OPENAI_API_KEY` | OpenAI API key for AI code analysis |
| `OPENAI_MODEL` | OpenAI model name (default: `gpt-4`) |
| `NVD_API_KEY` | NIST NVD API key for vulnerability lookups |
| `GITHUB_TOKEN` | GitHub token for advisory database access |
| `OSSINDEX_USER` | Sonatype OSS Index account email (optional, raises rate limits) |
| `OSSINDEX_TOKEN` | Sonatype OSS Index API token (optional, raises rate limits) |
| `OLLAMA_URL` | Ollama server URL (default: `http://localhost:11434`) |
| `OLLAMA_MODEL` | Ollama model name (e.g. `llama3`, `codellama`, `mistral`) |
| `LMSTUDIO_URL` | LM Studio server URL (default: `http://localhost:1234`) |
| `LMSTUDIO_MODEL` | LM Studio model name |
| `CALVIGIL_ENTERPRISE_URL` | Calvigil Enterprise URL for `calvigil push` |
| `CALVIGIL_API_KEY` | Calvigil Enterprise API key for `calvigil push` |
| `CALVIGIL_ENTERPRISE_API_KEY` | Alternate Enterprise API key variable |
| `CALVIGIL_PROJECT` | Project metadata for `calvigil push` |
| `CALVIGIL_REF` | Git ref metadata for `calvigil push` |
| `CALVIGIL_COMMIT` | Git commit metadata for `calvigil push` |
| `CALVIGIL_ENVIRONMENT` | Policy environment for `calvigil push` |
| `CALVIGIL_IDEMPOTENCY_KEY` | Safe retry key for `calvigil push` |

**Example — using environment variables:**

```bash
# Set keys via environment (add to ~/.zshrc or ~/.bashrc for persistence)
export OPENAI_API_KEY="sk-proj-abc123..."
export NVD_API_KEY="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
export GITHUB_TOKEN="ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

# Now run scans — keys are picked up automatically
calvigil scan /path/to/project
```

### Setting API Keys

Use `config set` to persist keys to the config file:

```bash
# Required for AI-powered code analysis
calvigil config set openai-key sk-proj-abc123def456...

# Choose a specific OpenAI model
calvigil config set openai-model gpt-4-turbo

# Optional: NVD key gives higher rate limits (50 req/30s vs 5 req/30s)
# Get one free at: https://nvd.nist.gov/developers/request-an-api-key
calvigil config set nvd-key xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx

# Optional: GitHub token for advisory database access
# Create at: https://github.com/settings/tokens
calvigil config set github-token ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx

# Optional: Sonatype OSS Index credentials for higher rate limits
# (anonymous access works without any setup)
# Register free at: https://ossindex.sonatype.org/
calvigil config set ossindex-user you@example.com
calvigil config set ossindex-token xxxxxxxx

# Optional: Calvigil Enterprise upload
calvigil config set enterprise-url https://calvigil.example.com
calvigil config set enterprise-key cvgk_...
```

### Viewing Configuration

```bash
# View a specific key (secrets are masked)
calvigil config get openai-key
# Output: ****abc1

calvigil config get openai-model
# Output: gpt-4-turbo

calvigil config get nvd-key
# Output: ****xxxx

calvigil config get enterprise-key
# Output: ****abcd
```

### All Config Keys

| Key | Required | Default | Description |
|-----|----------|---------|-------------|
| `openai-key` | For AI scan | — | OpenAI API key (`sk-proj-...` or `sk-...`) |
| `openai-model` | No | `gpt-4` | Model to use (`gpt-4`, `gpt-4-turbo`, `gpt-4o`, etc.) |
| `nvd-key` | No | — | NVD API key for higher rate limits |
| `github-token` | No | — | GitHub personal access token |
| `ossindex-user` | No | — | Sonatype OSS Index account email |
| `ossindex-token` | No | — | Sonatype OSS Index API token |
| `ollama-url` | No | `http://localhost:11434` | Ollama server URL |
| `ollama-model` | No | — | Ollama model name (e.g. `llama3`, `codellama`) |
| `lmstudio-url` | No | `http://localhost:1234` | LM Studio server URL |
| `lmstudio-model` | No | — | LM Studio model name |
| `enterprise-url` | For push | — | Calvigil Enterprise URL |
| `enterprise-key` | For push | — | Calvigil Enterprise API key (`cvgk_...`) |

---

## Commands Reference

### `scan`

Scan a project directory for vulnerabilities.

```
calvigil scan [path] [flags]
```

**Arguments:**

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `path` | No | `.` (current dir) | Path to the project directory |

**Flags:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `table` | Output format: `table`, `json`, `sarif`, `cyclonedx`, `openvex`, `spdx`, `html`, `pdf` |
| `--output` | `-o` | stdout | Write output to a file |
| `--minimum-package-age` | | disabled | Minimum npm and Python release age, for example `72h` |
| `--package-age-policy` | | `warn` | Choose `warn`, `require-approval` or `block` |
| `--package-age-exceptions` | | none | Trusted JSON file with approved, expiring release exceptions |
| `--prioritize` | | `false` | Rank findings using KEV, EPSS, reachability, scope, exposure and fix availability |
| `--environment` | | `unknown` | Deployment context for priority scoring |
| `--fail-on-priority` | | disabled | Fail at or above `critical`, `high`, `medium` or `low` |
| `--severity` | `-s` | (all) | Minimum severity filter: `critical`, `high`, `medium`, `low` |
| `--skip-ai` | — | `false` | Skip AI code analysis (dependency scan only) |
| `--skip-deps` | — | `false` | Skip dependency scan (code analysis only) |
| `--skip-semgrep` | — | `false` | Skip Semgrep SAST analysis |
| `--semgrep-rules` | — | (bundled) | Path to custom Semgrep rule YAML file or directory |
| `--pattern-rules` | — | — | Path to custom regex pattern rule YAML/JSON file or directory |
| `--disable-builtin-patterns` | — | `false` | Run only custom regex pattern rules from `--pattern-rules` |
| `--provider` | — | `auto` | AI provider: `openai`, `ollama`, `lmstudio`, or `auto` |
| `--ollama-url` | — | `http://localhost:11434` | Ollama server URL |
| `--ollama-model` | — | — | Ollama model name (e.g. `llama3`, `codellama`, `mistral`) |
| `--lmstudio-url` | — | `http://localhost:1234` | LM Studio server URL |
| `--lmstudio-model` | — | — | LM Studio model name |
| `--check-licenses` | — | `false` | Enable license compliance checking |
| `--verify-integrity` | — | `false` | Verify lockfile integrity hashes against package registries |
| `--no-cache` | — | `false` | Disable vulnerability response caching |
| `--cache-ttl` | — | `24h` | Cache TTL duration (e.g. `24h`, `1h`, `30m`) |
| `--verbose` | `-v` | `false` | Show detailed progress output |

---

See [release checks](docs/commands/release-checks.md) for pre-install examples, protected exception files, priority bands and CI exit codes.

### `scan-image`

Scan a container image for vulnerabilities. Requires [syft](https://github.com/anchore/syft).

```
calvigil scan-image <image> [flags]
```

**Arguments:**

| Argument | Required | Description |
|----------|----------|-------------|
| `image` | Yes | Image reference: `nginx:latest`, `docker-archive:image.tar`, `dir:/path` |

**Flags:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `table` | Output format: `table`, `json`, `sarif`, `cyclonedx`, `openvex`, `spdx`, `html`, `pdf` |
| `--output` | `-o` | stdout | Write output to a file |
| `--os-scan` | | `false` | Check Debian, Ubuntu and Alpine release support and advisories |
| `--recommend-fixes` | | `false` | Enable OS checks and recommend base updates when supported by evidence |
| `--offline` | | `false` | Skip advisory requests and retain inventory and lifecycle checks |
| `--prioritize` | | `false` | Rank findings using KEV, EPSS, reachability, scope, exposure and fix availability |
| `--environment` | | `unknown` | Deployment context for priority scoring |
| `--fail-on-priority` | | disabled | Fail at or above `critical`, `high`, `medium` or `low` |
| `--severity` | `-s` | (all) | Minimum severity filter: `critical`, `high`, `medium`, `low` |
| `--verbose` | `-v` | `false` | Show detailed progress output |

---

### `scan-license`

Scan project dependencies for license compliance. No API keys or vulnerability databases required.

Regular `calvigil scan --format json` reports now also perform best-effort license enrichment for package inventory data, so downstream SBOM and Enterprise inventory views receive declared licenses when registries provide them. Use `--check-licenses` or this standalone command when you also want compliance issues for copyleft and unknown licenses.

This command:
1. Detects project ecosystems and parses dependency manifests
2. Resolves missing license information from package registries (deps.dev, PyPI, npm, RubyGems)
3. Classifies each license as **permissive**, **copyleft**, or **unknown** using the SPDX license database (~610 identifiers)
4. Handles SPDX compound expressions (`OR`, `AND`, `WITH`)
5. Reports issues for copyleft and unknown licenses

```
calvigil scan-license [path] [flags]
```

**Arguments:**

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `path` | No | Current directory | Path to the project directory to scan |

**Flags:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `table` | Output format: `table`, `json`, `html`, `pdf` |
| `--output` | `-o` | stdout | Write output to a file |
| `--risk` | | (all) | Filter by risk level: `copyleft`, `unknown` |
| `--verbose` | `-v` | `false` | Show detailed progress output |

**SPDX Expression Handling:**
- **OR** expressions (e.g., `MIT OR Apache-2.0`): classified by the most permissive option (developer chooses)
- **AND** expressions (e.g., `MIT AND GPL-2.0`): classified by the most restrictive option (both apply)
- **WITH** exceptions (e.g., `GPL-2.0-only WITH Classpath-exception-2.0`): exception is ignored, base license is classified

**License-Only Reports:**
When using `scan-license`, HTML and PDF reports display only the License Compliance section — vulnerability-related sections (severity cards, dependency vulns, code analysis) are hidden. The report title changes to "License Compliance Report" and features an SVG donut chart showing the distribution of permissive, copyleft, and unknown licenses.

**Examples:**

```bash
# Scan current directory
calvigil scan-license

# Scan a specific project with verbose output
calvigil scan-license /path/to/project -v

# Output as JSON
calvigil scan-license --format json

# Show only copyleft license issues
calvigil scan-license --risk copyleft

# Show only unknown/unresolved licenses
calvigil scan-license --risk unknown

# Write report to file
calvigil scan-license --format json --output licenses.json

# Generate HTML license compliance report
calvigil scan-license --format html --output licenses.html

# Generate PDF license compliance report (requires Chrome/Chromium)
calvigil scan-license --format pdf --output licenses.pdf
```

---

### `push`

Push an existing Calvigil JSON report to Calvigil Enterprise.

```
calvigil push <report.json> [flags]
```

Generate the report first, then upload it:

```bash
calvigil scan . --skip-ai --format json --output calvigil.json
calvigil push calvigil.json \
  --project payments-service \
  --ref main \
  --commit "$(git rev-parse HEAD)" \
  --idempotency-key "payments-$(git rev-parse HEAD)" \
  --fail-on-policy
```

**Flags:**

| Flag | Default | Description |
|------|---------|-------------|
| `--server-url` | config/env | Calvigil Enterprise URL |
| `--api-key` | config/env | Enterprise API key. Prefer `CALVIGIL_API_KEY` in CI |
| `--project` | env | Project name override |
| `--ref` | env | Git ref |
| `--commit` | env | Git commit SHA |
| `--environment` | env | Policy environment such as `dev`, `staging`, or `prod` |
| `--idempotency-key` | env | Safe retry key. Duplicate pushes return the original scan |
| `--fail-on-policy` | `false` | Evaluate policy first and exit non-zero without storing if it fails |
| `--evaluate-only` | `false` | Evaluate policy without storing the scan |
| `--timeout` | `30s` | HTTP timeout |

**Environment:**

```bash
export CALVIGIL_ENTERPRISE_URL="https://calvigil.example.com"
export CALVIGIL_API_KEY="cvgk_..."
```

---

### `scan-binary`

Scan compiled binaries and archives for embedded dependency vulnerabilities.

```
calvigil scan-binary <path> [flags]
```

**Arguments:**

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `path` | Yes | — | Path to a binary file, archive, or directory to scan recursively |

**Flags:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `table` | Output format: `table`, `json`, `sarif`, `cyclonedx`, `openvex`, `spdx`, `html`, `pdf` |
| `--output` | `-o` | stdout | Write output to a file |
| `--prioritize` | | `false` | Rank findings using KEV, EPSS, reachability, scope, exposure and fix availability |
| `--environment` | | `unknown` | Deployment context for priority scoring |
| `--fail-on-priority` | | disabled | Fail at or above `critical`, `high`, `medium` or `low` |
| `--severity` | `-s` | (all) | Minimum severity filter: `critical`, `high`, `medium`, `low` |
| `--verbose` | `-v` | `false` | Show detailed progress output |

---

### `scan-iac`

Scan Infrastructure-as-Code files for security misconfigurations.

```
calvigil scan-iac <path> [flags]
```

**Arguments:**

| Argument | Required | Default | Description |
|----------|----------|---------|-------------|
| `path` | Yes | — | Path to an IaC file or directory to scan recursively |

**Flags:**

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--format` | `-f` | `table` | Output format: `table`, `json`, `sarif`, `cyclonedx`, `openvex`, `spdx`, `html`, `pdf` |
| `--output` | `-o` | stdout | Write output to a file |
| `--severity` | `-s` | (all) | Minimum severity filter: `critical`, `high`, `medium`, `low` |
| `--verbose` | `-v` | `false` | Show detailed progress output |

---

### `config set`

Set a configuration value.

```
calvigil config set <key> <value>
```

**Examples:**

```bash
calvigil config set openai-key sk-proj-abc123...
calvigil config set openai-model gpt-4o
calvigil config set nvd-key xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
calvigil config set github-token ghp_xxxxxxxxxxxx
calvigil config set ollama-url http://localhost:11434
calvigil config set ollama-model llama3
calvigil config set enterprise-url https://calvigil.example.com
calvigil config set enterprise-key cvgk_...
```

---

### `config get`

Get a configuration value (secrets are masked).

```
calvigil config get <key>
```

**Examples:**

```bash
calvigil config get openai-model
# Output: gpt-4o

calvigil config get openai-key
# Output: ****23...
```

---

### `version`

Print the version.

```bash
calvigil version
# Output: calvigil v0.1.0 (built with go1.26.0)
```

---

## Scan Examples

### 1. Basic Dependency Scan (No API Keys Needed)

Scan a Node.js project's dependencies against the OSV database:

```bash
calvigil scan --skip-ai /path/to/node-project
```

**Example output:**

```
🔍 Calvigil Scan Results for /path/to/node-project
   Scanned 142 packages across 1 ecosystems in 2.3s

📦 Dependency Vulnerabilities (3 found)

╭──────────┬────────────────────┬──────────────┬─────────┬────────────┬─────────┬────────────────────────────────────────╮
│ SEVERITY │ ID                 │ PACKAGE      │ VERSION │ TYPE       │ FIXED   │ SUMMARY                                │
├──────────┼────────────────────┼──────────────┼─────────┼────────────┼─────────┼────────────────────────────────────────┤
│ CRITICAL │ GHSA-xxxx-xxxx     │ lodash       │ 4.17.15 │ Direct     │ 4.17.21 │ Prototype Pollution in lodash           │
│ HIGH     │ CVE-2023-xxxxx     │ express      │ 4.17.1  │ Direct     │ 4.17.3  │ Open redirect vulnerability             │
│ MEDIUM   │ CVE-2022-xxxxx     │ minimatch    │ 3.0.4   │ Transitive │ 3.1.2   │ ReDoS vulnerability                     │
╰──────────┴────────────────────┴──────────────┴─────────┴────────────┴─────────┴────────────────────────────────────────╯

Summary: 3 total vulnerabilities
  🔴 Critical: 1
  🟠 High:     1
  🟡 Medium:   1
```

---

### 2. Verbose Mode

See detailed progress during scanning:

```bash
calvigil scan --skip-ai -v /path/to/go-project
```

**Example output:**

```
🔍 Scanning /path/to/go-project ...

📂 Detecting project ecosystems...
   Found 1 manifest files across 1 ecosystems
   - go.mod (Go)

📦 Parsing dependencies...
   Parsed 5 packages from go.mod
   Total: 5 packages (3 direct, 2 transitive)

🔎 Querying vulnerability databases...
   Skipping NVD (no API key configured)
   Skipping GitHub Advisory (no token configured)
   Found 0 dependency vulnerabilities

✅ No vulnerabilities found in /path/to/go-project
   Scanned 5 packages across 1 ecosystems in 1s
```

---

### 3. JSON Output

Get machine-readable JSON output for scripting and pipelines:

```bash
calvigil scan --skip-ai --format json /path/to/project
```

**Example output:**

```json
{
  "project_path": "/path/to/project",
  "ecosystems": ["npm"],
  "total_packages": 142,
  "vulnerabilities": [
    {
      "id": "GHSA-xxxx-xxxx",
      "aliases": ["CVE-2021-23337"],
      "summary": "Prototype Pollution in lodash",
      "severity": "CRITICAL",
      "score": 9.8,
      "package": {
        "name": "lodash",
        "version": "4.17.15",
        "ecosystem": "npm",
        "file_path": "/path/to/project/package-lock.json"
      },
      "fixed_in": "4.17.21",
      "source": "osv",
      "references": ["https://github.com/advisories/GHSA-xxxx-xxxx"]
    }
  ],
  "scanned_at": "2026-03-12T10:30:00Z",
  "duration": 2300000000
}
```

**Pipe to `jq` for filtering:**

```bash
# Count critical vulnerabilities
calvigil scan --skip-ai --format json . | jq '[.vulnerabilities[] | select(.severity == "CRITICAL")] | length'

# List all affected packages
calvigil scan --skip-ai --format json . | jq '.vulnerabilities[].package.name'

# Get only package names with fixes available
calvigil scan --skip-ai --format json . | jq '.vulnerabilities[] | select(.fixed_in != "") | {package: .package.name, current: .package.version, fix: .fixed_in}'
```

---

### 4. SARIF Output (for GitHub Code Scanning / VS Code)

Generate SARIF v2.1.0 output for integration with GitHub Code Scanning or VS Code:

```bash
# Write SARIF to file
calvigil scan --format sarif --output results.sarif /path/to/project
```

**Upload to GitHub Code Scanning:**

```bash
# In a GitHub Actions workflow:
- name: Run security scan
  run: calvigil scan --format sarif --output results.sarif --skip-ai .

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: results.sarif
```

**Example SARIF output:**

```json
{
  "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json",
  "version": "2.1.0",
  "runs": [{
    "tool": {
      "driver": {
        "name": "calvigil",
        "version": "0.1.0",
        "rules": [{
          "id": "SEC-005",
          "shortDescription": { "text": "Hardcoded Secret or API Key" },
          "defaultConfiguration": { "level": "error" }
        }]
      }
    },
    "results": [{
      "ruleId": "SEC-005",
      "level": "error",
      "message": { "text": "Hardcoded Secret or API Key" },
      "locations": [{
        "physicalLocation": {
          "artifactLocation": { "uri": "src/config.py" },
          "region": { "startLine": 15 }
        }
      }]
    }]
  }]
}
```

---

### 5. CycloneDX SBOM Output

Generate a CycloneDX v1.5 Software Bill of Materials with vulnerability data:

```bash
calvigil scan --format cyclonedx --output sbom.json /path/to/project
```

**Example CycloneDX output:**

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.5",
  "version": 1,
  "metadata": {
    "timestamp": "2026-03-13T10:00:00Z",
    "tools": [{ "vendor": "calvigil", "name": "calvigil", "version": "0.1.0" }]
  },
  "components": [
    {
      "type": "library",
      "name": "lodash",
      "version": "4.17.15",
      "purl": "pkg:npm/lodash@4.17.15"
    }
  ],
  "vulnerabilities": [
    {
      "id": "GHSA-xxxx-xxxx",
      "ratings": [{ "severity": "high", "score": 7.5 }],
      "description": "Prototype Pollution in lodash",
      "recommendation": "Upgrade to 4.17.21",
      "affects": [{ "ref": "pkg:npm/lodash@4.17.15" }]
    }
  ]
}
```

CycloneDX output includes AI enrichment analysis when available (mapped to CycloneDX analysis states: `exploitable`, `false_positive`, `in_triage`).

---

### 6. OpenVEX Output

Generate an OpenVEX v0.2.0 document for vulnerability exploitability exchange:

```bash
calvigil scan --format openvex --output vex.json /path/to/project
```

**Example OpenVEX output:**

```json
{
  "@context": "https://openvex.dev/ns/v0.2.0",
  "@id": "https://calvigil/vex/xxxxxxxx",
  "author": "calvigil",
  "timestamp": "2026-03-13T10:00:00Z",
  "statements": [
    {
      "vulnerability": { "@id": "https://osv.dev/vulnerability/GHSA-xxxx-xxxx", "name": "GHSA-xxxx-xxxx" },
      "products": [{
        "@id": "pkg:npm/lodash@4.17.15",
        "subcomponents": [{ "@id": "pkg:npm/lodash@4.17.15" }]
      }],
      "status": "affected",
      "action_statement": "Upgrade lodash from 4.17.15 to 4.17.21"
    }
  ]
}
```

OpenVEX statuses are determined by AI enrichment confidence:
- **HIGH confidence** → `affected`
- **MEDIUM confidence** → `under_investigation`
- **LOW confidence** → `not_affected` (with justification)
- **No AI enrichment** → `affected` (default)

---

### 7. HTML Report

Generate a professional, self-contained HTML report with severity charts, color-coded badges, and AI enrichment details. Ideal for sharing with management, MIS teams, or non-technical stakeholders:

```bash
calvigil scan --format html --output report.html /path/to/project
```

The HTML report includes:
- **Executive summary cards** — total, critical, high, medium, low counts at a glance
- **Severity distribution bar** — visual breakdown by severity
- **Dependency vulnerability table** — sorted by severity with package info, fix versions
- **Code analysis & Semgrep findings** — file locations, line numbers
- **AI enrichment details** — impact, confidence, remediation, suppression rationale
- **Print-friendly CSS** — looks good when printed from a browser

The report is fully self-contained (all CSS embedded) with no external dependencies.

---

### 8. PDF Report

Generate a print-ready PDF report. This uses headless Chrome/Chromium (`--print-to-pdf`) to convert the HTML report to PDF:

```bash
# Chrome is typically pre-installed; or install it:
brew install --cask google-chrome   # macOS
brew install --cask chromium         # macOS (Chromium)
apt-get install chromium-browser     # Debian/Ubuntu

# Generate PDF
calvigil scan --format pdf --output report.pdf /path/to/project

# Or point to a custom Chrome binary
export CHROME_PATH=/usr/bin/chromium
calvigil scan --format pdf --output report.pdf /path/to/project
```

The PDF uses Chrome's print engine for pixel-perfect rendering of CSS grid, flexbox, and media queries. It contains the same content as the HTML report.

---

### 9. Filter by Severity

Only show vulnerabilities at or above a given severity level:

```bash
# Only critical
calvigil scan --severity critical /path/to/project

# High and above (high + critical)
calvigil scan --severity high /path/to/project

# Medium and above
calvigil scan -s medium /path/to/project
```

---

### 10. Write Output to File

```bash
# Table output to file
calvigil scan --output report.txt /path/to/project

# JSON to file
calvigil scan --format json --output report.json /path/to/project

# SARIF to file
calvigil scan --format sarif --output results.sarif /path/to/project

# CycloneDX SBOM to file
calvigil scan --format cyclonedx --output sbom.json /path/to/project

# OpenVEX to file
calvigil scan --format openvex --output vex.json /path/to/project

# HTML report
calvigil scan --format html --output report.html /path/to/project

# PDF report (requires Chrome or Chromium)
calvigil scan --format pdf --output report.pdf /path/to/project
```

---

### 11. AI-Powered Code Analysis

**Prerequisites:** Set your OpenAI API key first.

```bash
# Set key (one-time)
calvigil config set openai-key sk-proj-abc123def456...

# Or use environment variable
export OPENAI_API_KEY="sk-proj-abc123def456..."
```

**Run a full scan (dependencies + AI):**

```bash
calvigil scan -v /path/to/project
```

**Example output with AI findings:**

```
🔍 Calvigil Scan Results for /path/to/project
   Scanned 28 packages across 2 ecosystems in 12.4s

📦 Dependency Vulnerabilities (1 found)

╭──────────┬────────────────────┬──────────────┬─────────┬────────┬─────────┬──────────────────────────────╮
│ SEVERITY │ ID                 │ PACKAGE      │ VERSION │ TYPE   │ FIXED   │ SUMMARY                      │
├──────────┼────────────────────┼──────────────┼─────────┼────────┼─────────┼──────────────────────────────┤
│ HIGH     │ CVE-2023-xxxxx     │ pyyaml       │ 5.3.1   │ Direct │ 6.0.1   │ Arbitrary code execution     │
╰──────────┴────────────────────┴──────────────┴─────────┴────────┴─────────┴──────────────────────────────╯

🔬 Code Analysis Findings (3 found)

╭──────────┬─────────┬────────────────────┬──────┬──────────────────────────────────────────────────╮
│ SEVERITY │ ID      │ FILE               │ LINE │ FINDING                                          │
├──────────┼─────────┼────────────────────┼──────┼──────────────────────────────────────────────────┤
│ CRITICAL │ SEC-003 │ app/views.py       │   42 │ Potential Command Injection                      │
│ HIGH     │ SEC-005 │ config/settings.py │   15 │ Hardcoded Secret or API Key                      │
│ HIGH     │ AI-001  │ app/views.py       │   67 │ SQL query built from unsanitized user input       │
╰──────────┴─────────┴────────────────────┴──────┴──────────────────────────────────────────────────╯

Summary: 4 total vulnerabilities
  🔴 Critical: 1
  🟠 High:     3
```

---

### 12. AI-Only Scan (Skip Dependency Checking)

Only run code analysis (pattern matching + AI):

```bash
calvigil scan --skip-deps -v /path/to/project
```

---

### 13. Full Scan (Dependencies + AI Code Analysis)

Run everything — dependencies against all CVE databases and AI code analysis:

```bash
# Set up all keys for maximum coverage
calvigil config set openai-key sk-proj-...
calvigil config set nvd-key xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
calvigil config set github-token ghp_xxxxxxxxxxxx

# Full scan with all databases + AI
calvigil scan -v /path/to/project
```

---

## Semgrep SAST Engine

The scanner integrates with [Semgrep CE](https://semgrep.dev/) (Community Edition) for static application security testing. Semgrep is automatically detected and used when available.

### Setup

```bash
# Install Semgrep
pip install semgrep

# Verify installation
semgrep --version
```

When Semgrep is not installed, the scanner gracefully skips SAST analysis and continues with dependency scanning and AI analysis.

### Bundled Rule Packs

The scanner ships with **101 bundled Semgrep rules** in `rules/semgrep/`:

**`owasp-top10.yaml`** — 32 rules covering OWASP Top 10 + SonarQube-aligned:

| Category | Languages | Rules | SonarQube Ref |
|----------|-----------|-------|---------------|
| SQL Injection | Go, Python, Java, JS | Format string + concatenation patterns | S2077 |
| Command Injection | Go, Python, JS | `exec.Command`, `subprocess`, `child_process` | S2076 |
| Path Traversal | Go, Python | Unsanitized path joins | S2083 |
| Hardcoded Secrets | All | API keys, passwords, tokens in source | S6418 |
| Insecure TLS | Go, Python | `InsecureSkipVerify`, disabled cert checks | S4830 |
| Weak Crypto (Hash) | Go, Python | MD5, SHA1 for security purposes | S4790 |
| Weak Cipher | Go, Java | DES, 3DES, RC4, Blowfish, AES/ECB | S5547 |
| XSS | Go, JS | Template injection, `innerHTML` | S5131 |
| Insecure Deserialization | Python, Java | `pickle.loads`, `ObjectInputStream` | S5135 |
| SSRF | Go, Python | Unvalidated URL from user input | S5144 |
| Insecure Random | Go, Python, Java, JS | `math/rand`, `random`, `Math.random()` | S2245 |
| XXE | Java, Python | Unprotected XML parsers | S2755 |
| JWT Misconfiguration | Python | `verify=False`, `algorithm="none"` | S3649 |
| Open Redirect | Go, Python, JS | Redirect with user-controlled URL | S5146 |

**`language-specific.yaml`** — 20 language-specific rules:

| Language | Rules |
|----------|-------|
| Go | `unsafe.Pointer`, `http.Server` without timeouts, `defer` in loop, SQL query concat, error wrapping |
| Python | Flask debug mode, bind to `0.0.0.0`, `assert` for auth, Django raw SQL, insecure `tempfile.mktemp` |
| JavaScript/TypeScript | `eval()`, CORS wildcard `*`, JWT without verification, prototype pollution |
| Java | XXE-vulnerable XML parser, ECB mode encryption, weak ciphers (DES/RC4), insufficient RSA key size |

**`ai-code-quality.yaml`** — 22 AI-code-quality rules:

| Category | Languages | Examples |
|----------|-----------|----------|
| Resource leaks | Go, Python, Java | unclosed HTTP bodies, files without context managers, streams without close |
| Race/shared state | Go, Python | goroutine loop capture, global maps without mutex, mutable defaults |
| Error handling | Go, Python, JS/TS | ignored Go errors, bare `except`, empty catch blocks |
| Deprecated APIs | Go, Python, JS/TS | `ioutil`, `distutils`, `new Buffer()` |
| Performance and validation | Go, Python, JS/TS | string concat loops, await-in-loop, unchecked conversions |
| Insecure defaults | Go | permissive CORS, TLS skip verify, sensitive logging |

**`community-aligned.yaml`** — 27 original Calvigil rules added after comparing against the public `semgrep/semgrep-rules` repository:

| Gap Area | Added Coverage |
|----------|----------------|
| Python frameworks | Django CSRF bypass, Django `mark_safe`, Flask template strings, FastAPI wildcard CORS with credentials, Jinja2 autoescape disabled |
| Python HTTP clients | `requests` with `verify=False` |
| JavaScript/TypeScript | React `dangerouslySetInnerHTML`, Express insecure session cookie, child process shell execution, Sequelize raw query concat, JWT `none` algorithm |
| Go | JWT parse without verification, insecure gRPC transport, archive extraction path traversal |
| Java/Spring | CSRF disabled, SpEL expression injection, LDAP filter concatenation |
| C/C++ | `gets`, unbounded string copy/formatting, `system()` |
| PHP/Ruby | `eval`, `unserialize`, Laravel debug enabled, Ruby YAML load, Rails CSRF weakening |
| Dockerfile/Bash | root container user, curl/wget piped directly to shell |

Calvigil does **not** vendor upstream community YAML directly because those rules are distributed under the Semgrep Rules License. The bundled community-aligned pack is original Calvigil rule content with similar defensive coverage.

### Custom Rules

Point the scanner at your own Semgrep rule directory or a single YAML file:

```bash
# Use a custom rules directory
calvigil scan --semgrep-rules ./my-company-rules/ /path/to/project

# Use one specific rule pack
calvigil scan --semgrep-rules ./rules/semgrep/community-aligned.yaml /path/to/project

# Rules are standard Semgrep YAML format
# See: https://semgrep.dev/docs/writing-rules/rule-syntax/
```

Project-local `.semgrep/` and `.semgrep.yml` rules are ignored by default because
rules execute inside the scanner process. Load them only when the repository is
trusted:

```bash
calvigil scan --trust-project-rules /path/to/trusted-project
```

Bundled rules are discovered from either `rules/semgrep/` in the current
working directory or `rules/semgrep/` next to the `calvigil` binary. If you
run a packaged binary from another directory, either ship that directory next
to the binary or pass `--semgrep-rules /absolute/path/to/rules/semgrep` or
`--semgrep-rules /absolute/path/to/rules/semgrep/community-aligned.yaml`.
Calvigil intentionally does not use Semgrep `--config auto`; Semgrep auto
configuration requires metrics to be enabled, while Calvigil runs Semgrep with
metrics disabled.

### Custom Regex Pattern Rules

Use custom regex rule packs for fast, line-oriented checks that do not require
Semgrep or an AI provider:

```bash
calvigil scan --pattern-rules ./company-patterns.yaml /path/to/project
```

Rule packs can be YAML or JSON files, or directories containing `.yaml`, `.yml`,
or `.json` files:

```yaml
rules:
  - id: CUSTOM-001
    name: Query-string tenant scope
    description: Tenant scope is read from a query string and must be authorized against request context.
    severity: HIGH
    pattern: 'URL\.Query\(\)\.Get\("tenant"\)'
    languages: [".go"]
```

Custom regex rules use Go RE2 syntax. Project-local rule packs require
`--trust-project-rules`, and duplicate built-in rule IDs are rejected unless
you intentionally run only custom rules with `--disable-builtin-patterns`.

### Skipping Semgrep

```bash
# Skip Semgrep analysis entirely
calvigil scan --skip-semgrep /path/to/project
```

**Example output with Semgrep findings:**

```
🛡️ Semgrep SAST Findings (2 found)

╭──────────┬─────────────────────┬────────────────┬──────┬────────────────────────────────────────╮
│ SEVERITY │ ID                  │ FILE           │ LINE │ FINDING                                │
├──────────┼─────────────────────┼────────────────┼──────┼────────────────────────────────────────┤
│ CRITICAL │ SG-command-inject   │ handler.go     │   42 │ Command injection via exec.Command     │
│ HIGH     │ SG-sql-injection    │ db/queries.py  │   15 │ SQL injection via string formatting     │
╰──────────┴─────────────────────┴────────────────┴──────┴────────────────────────────────────────╯
```

---

## Standards Support

### PURL (Package URL)

All packages are identified using standard [Package URLs](https://github.com/package-url/purl-spec). PURLs appear in JSON, CycloneDX, and OpenVEX output.

**Format:** `pkg:<type>/<namespace>/<name>@<version>`

| Ecosystem | PURL Type | Example |
|-----------|-----------|---------|
| Go | `golang` | `pkg:golang/github.com/hashicorp/vault@v1.15.2` |
| npm | `npm` | `pkg:npm/@babel/helpers@7.15.4` |
| npm (unscoped) | `npm` | `pkg:npm/ajv@6.12.6` |
| PyPI | `pypi` | `pkg:pypi/requests@2.28.0` |
| Maven | `maven` | `pkg:maven/org.apache.logging.log4j/log4j-core@2.17.0` |
| Rust | `cargo` | `pkg:cargo/serde@1.0.180` |
| Ruby | `gem` | `pkg:gem/rails@7.0.4` |
| PHP | `composer` | `pkg:composer/monolog/monolog@3.5.0` |
| C/C++ | `conan` | `pkg:conan/openssl@3.1.0` |

PURLs are auto-generated from package metadata and appear in:
- JSON output: `package.purl` field
- CycloneDX: `components[].purl` and `vulnerabilities[].affects[].ref`
- OpenVEX: `statements[].products[].@id`

### CycloneDX v1.5

The CycloneDX output produces a complete SBOM/VDR (Software Bill of Materials / Vulnerability Disclosure Report):

```bash
calvigil scan --format cyclonedx --output sbom.json /path/to/project
```

**Includes:**
- **Metadata**: scan timestamp, tool information
- **Components**: all detected packages with PURLs
- **Vulnerabilities**: all findings with severity ratings, descriptions, fixed-in versions, advisories, and affected component references
- **AI Analysis**: when enrichment is available, mapped to CycloneDX analysis states (`exploitable`, `false_positive`, `in_triage`)

Compatible with tools that consume CycloneDX: [Dependency-Track](https://dependencytrack.org/), [OWASP DefectDojo](https://defectdojo.com/), [Grype](https://github.com/anchore/grype), etc.

### OpenVEX v0.2.0

The OpenVEX output produces a VEX document for communicating vulnerability exploitability:

```bash
calvigil scan --format openvex --output vex.json /path/to/project
```

**Includes:**
- **Context**: OpenVEX v0.2.0 namespace
- **Statements**: one per vulnerability with product PURLs
- **Status**: `affected`, `not_affected`, or `under_investigation`
- **Justification**: AI-derived rationale for non-affected status
- **Action**: remediation guidance (e.g., upgrade instructions)

### SPDX 2.3

The SPDX output produces an SBOM compliant with the [SPDX 2.3 specification](https://spdx.github.io/spdx-spec/v2.3/):

```bash
calvigil scan --format spdx --output sbom.spdx.json /path/to/project
```

**Includes:**
- **Document info**: SPDX version, data license (CC0-1.0), document namespace with UUID
- **Packages**: all detected dependencies with PURLs, names, versions, and SPDX external references
- **Relationships**: `DESCRIBES` (root → packages) and `DEPENDS_ON` relationships
- **Vulnerability annotations**: scan findings annotated with severity and advisory references

Compatible with SPDX ecosystem tools and compliance workflows.

VEX status is derived from AI enrichment confidence:

| AI Confidence | VEX Status | Meaning |
|---------------|------------|---------|
| HIGH | `affected` | Confirmed exploitable |
| MEDIUM | `under_investigation` | Needs further review |
| LOW | `not_affected` | Likely not exploitable (with justification) |
| N/A | `affected` | Default when no AI enrichment |

Compatible with the [OpenVEX](https://openvex.dev/) ecosystem and tools like [vexctl](https://github.com/openvex/vexctl).

---

## Transitive Dependency Scanning

Calvigil distinguishes **direct** dependencies (explicitly declared in your manifest) from **transitive** (indirect) dependencies pulled in by your direct dependencies. This helps prioritize remediation — a vulnerability in a direct dependency you control is more actionable than one buried deep in the transitive tree.

### How It Works

Each parser uses the best available signal for the ecosystem:

| Ecosystem | Detection Method |
|-----------|------------------|
| **Go** | `// indirect` comment in `go.mod` |
| **npm** (v2/v3) | `node_modules/` nesting depth — depth 1 = direct, depth 2+ = transitive |
| **npm** (v1) | Recursive tree walk of nested `dependencies` objects |
| **Rust** | First `[[package]]` in `Cargo.lock` is root; its `dependencies` list = direct; all others = transitive |
| **Ruby** | Indentation in `Gemfile.lock` — 4-space = direct gem, 6+ space = transitive sub-dependency |
| **PHP** | Cross-references `composer.json` `require`/`require-dev` fields; packages not listed = transitive |
| **Python** (poetry/uv) | Cross-references `pyproject.toml` dependency declarations |
| **Python** (requirements.txt, Pipfile.lock) | All treated as direct (conservative default — these formats don't encode hierarchy) |
| **Java** | All treated as direct (Maven/Gradle resolution requires build tool execution) |

### Output Indicators

**Terminal table** — a "Type" column shows "Direct" or "Transitive":

```
╭──────────┬────────────────────┬──────────────┬─────────┬────────────┬─────────┬──────────────────────────╮
│ SEVERITY │ ID                 │ PACKAGE      │ VERSION │ TYPE       │ FIXED   │ SUMMARY                  │
├──────────┼────────────────────┼──────────────┼─────────┼────────────┼─────────┼──────────────────────────┤
│ HIGH     │ GHSA-xxxx-xxxx     │ lodash       │ 4.17.15 │ Direct     │ 4.17.21 │ Prototype Pollution      │
│ MEDIUM   │ CVE-2022-xxxxx     │ cookie       │ 0.4.1   │ Transitive │ 0.5.0   │ Cookie parsing flaw      │
╰──────────┴────────────────────┴──────────────┴─────────┴────────────┴─────────┴──────────────────────────╯
```

**Verbose mode** — package summary includes direct/transitive breakdown:

```
📦 Parsing dependencies...
   Total: 142 packages (38 direct, 104 transitive)
```

**Dependency path** — transitive packages are tagged in the dep path:

```
Dep Path: my-project → package-lock.json → cookie@0.4.1 [transitive]
```

**HTML report** — a gray "transitive" badge appears next to the severity badge on transitive dependency findings.

**JSON output** — each package includes `"indirect": true` or `"indirect": false`.

**CycloneDX** — direct dependencies use `"scope": "required"`, transitive use `"scope": "optional"` (per CycloneDX spec).

**SARIF** — transitive packages are annotated as `(transitive)` in the result message.

### Conservative Defaults

When the companion manifest (e.g., `composer.json`, `pyproject.toml`) is not found, or the lock file format doesn't encode hierarchy (e.g., `requirements.txt`), all packages default to **direct**. This avoids false transitive classifications.

---

## AI Use Cases

The AI analyzer works in two stages:
1. **Pattern matching** (always runs, no API key needed) — fast regex-based detection of common vulnerability patterns
2. **OpenAI GPT-4 deep analysis** (requires API key) — sends flagged code snippets for semantic analysis, confirms/dismisses false positives, and finds additional issues

### Detecting SQL Injection

**Vulnerable code (`app/db.py`):**

```python
def get_user(username):
    query = "SELECT * FROM users WHERE name = '" + username + "'"
    cursor.execute(query)
```

**Scanner output:**

```
│ HIGH │ SEC-002 │ app/db.py │ 2 │ Potential SQL Injection (string concat) │
```

**AI recommendation (with `--verbose`):**

> SQL query built with string concatenation from user input. Use parameterized queries:
> ```python
> cursor.execute("SELECT * FROM users WHERE name = %s", (username,))
> ```

---

### Finding Hardcoded Secrets

**Vulnerable code (`config.js`):**

```javascript
const API_KEY = "sk-proj-abc123def456ghi789jkl012mno345";
const DB_PASSWORD = "super_secret_password_123";
```

**Scanner output:**

```
│ HIGH     │ SEC-005 │ config.js │  1 │ Hardcoded Secret or API Key │
│ HIGH     │ SEC-005 │ config.js │  2 │ Hardcoded Secret or API Key │
```

---

### Identifying Command Injection

**Vulnerable code (`handler.go`):**

```go
func runCommand(w http.ResponseWriter, r *http.Request) {
    cmd := r.URL.Query().Get("cmd")
    out, _ := exec.Command("sh", "-c", cmd).Output()
    w.Write(out)
}
```

**Scanner output:**

```
│ CRITICAL │ SEC-003 │ handler.go │ 3 │ Potential Command Injection │
```

---

### Catching Insecure TLS Configuration

**Vulnerable code (`client.go`):**

```go
tr := &http.Transport{
    TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
}
```

**Scanner output:**

```
│ CRITICAL │ SEC-010 │ client.go │ 2 │ TLS Certificate Verification Disabled │
```

---

### OWASP Top 10 Coverage

The scanner detects vulnerabilities mapped to the OWASP Top 10:

| OWASP Category | Detection Rules |
|----------------|----------------|
| A01: Broken Access Control | AI analysis of auth/middleware patterns, SEC-017 (Ruby mass assignment), SEC-025 (open redirect) |
| A02: Cryptographic Failures | SEC-007 (weak MD5/SHA1), SEC-005 (hardcoded secrets), SEC-006 (AWS keys), SEC-019 (weak ciphers), SEC-026 (private keys), SEC-027 (connection strings), SEC-028 (bearer tokens), SEC-029 (generic secrets) |
| A03: Injection | SEC-001/SEC-002 (SQL injection), SEC-003 (command injection), SEC-008 (XSS), SEC-015 (C format string), SEC-016 (PHP file inclusion) |
| A04: Insecure Design | AI analysis of architectural patterns, SEC-013 (unsafe Rust), SEC-018 (insecure random) |
| A05: Security Misconfiguration | SEC-010 (TLS disabled), SEC-012 (CORS wildcard), SEC-009 (HTTP), SEC-021 (JWT misconfiguration), SEC-022 (debug mode) |
| A06: Vulnerable Components | Dependency scanning (OSV, OSS Index, NVD, GitHub Advisory) with direct/transitive classification, license compliance |
| A07: Auth Failures | AI analysis of authentication code, SEC-021 (JWT disabled) |
| A08: Data Integrity | SEC-011 (insecure deserialization), SEC-020 (XXE) |
| A09: Logging Failures | AI analysis of logging practices, SEC-023 (empty error handler) |
| A10: SSRF | SEC-004 (path traversal), SEC-014 (C buffer overflow), SEC-024 (SSRF), AI analysis of URL handling |

---

## AI Enrichment Layer

When an OpenAI API key is configured, the scanner automatically enriches **all** vulnerabilities (both dependency and code findings) with structured AI analysis. This provides actionable context beyond raw CVE data.

### How It Works

1. **Evidence collection** — For each finding, the scanner builds a structured evidence block containing: package name/version, advisory text, severity, CVSS score, dependency path, file locations, code snippets, matched pattern rules, reachability hints, and known fix versions.
2. **AI analysis** — Evidence blocks are batched and sent to GPT-4 with a specialized enrichment prompt.
3. **Structured output** — The model returns structured fields (not free-form text) that are attached to each vulnerability.

### Enrichment Output Fields

| Field | Description |
|-------|-------------|
| **Summary** | 3-line summary: (1) what the vuln is, (2) how it's exploited, (3) affected component |
| **Likely Impact** | Realistic impact assessment (e.g., "Remote code execution via crafted YAML payload") |
| **Confidence** | HIGH / MEDIUM / LOW — whether this is a real, exploitable issue in context |
| **Minimal Remediation** | Smallest targeted fix (e.g., "Upgrade lodash from 4.17.15 to 4.17.21") |
| **Suppression Rationale** | Draft rationale for accepting risk (e.g., "Only used in test fixtures") |

### Example Enriched Output

**Table format** (with enrichment details printed below each table):

```
📦 Dependency Vulnerabilities (1 found)

╭──────────┬────────────────┬────────┬────────┬────────┬─────────┬──────────────────────────╮
│ Severity │ ID             │ Package│ Version│ Type   │ Fixed In│ Summary                  │
├──────────┼────────────────┼────────┼────────┼────────┼─────────┼──────────────────────────┤
│ HIGH     │ GHSA-xxxx-xxxx │ lodash │ 4.17.15│ Direct │ 4.17.21 │ Prototype Pollution      │
╰──────────┴────────────────┴────────┴────────┴────────┴─────────┴──────────────────────────╯

  🤖 AI Enrichment Details:

  ── GHSA-xxxx-xxxx (HIGH) [Confidence: HIGH] ──
     Prototype pollution in lodash < 4.17.21.
     Attacker can inject properties via mergeWith or zipObjectDeep.
     Affects lodash used in server-side request parsing.
     Impact: Remote DoS or privilege escalation via __proto__ injection
     Fix: Upgrade lodash from 4.17.15 to 4.17.21
     Suppress: Only used in build tooling; not reachable from user input
```

**JSON format** — enrichment fields appear directly on each vulnerability object:

```json
{
  "id": "GHSA-xxxx-xxxx",
  "severity": "HIGH",
  "ai_enrichment": {
    "summary": "Prototype pollution in lodash < 4.17.21.\nAttacker can inject...",
    "likely_impact": "Remote DoS or privilege escalation via __proto__ injection",
    "confidence": "HIGH",
    "minimal_remediation": "Upgrade lodash from 4.17.15 to 4.17.21",
    "suppression_rationale": "Only used in build tooling; not reachable from user input"
  }
}
```

**SARIF format** — enrichment is appended to the result message text for compatibility with code scanning tools.

### Graceful Degradation

Enrichment is processed in batches (20 findings per batch for OpenAI, 10 for Ollama). If a batch fails — due to malformed JSON, incorrect finding IDs in the response, or a timeout — that batch is **silently skipped** and the scan continues. This means:

- The scan **always completes**, even with unreliable models
- You may see partial enrichment (e.g., "Enriched 65/101 findings")
- Failed batches are logged in verbose mode (`-v`)

Smaller local models (≤3B parameters) have limited ability to produce well-structured JSON, which leads to lower enrichment rates. For best results:

| Model | Enrichment Rate | Notes |
|-------|----------------|-------|
| GPT-4 / GPT-4o (OpenAI) | ~100% | Most reliable, requires API key |
| `llama3:8b`, `qwen3:8b` | ~90–95% | Good balance of quality and speed |
| `codellama:13b`, `mistral:7b` | ~85–95% | Strong for code-focused analysis |
| `qwen3:1.7b`, `phi3:mini` | ~50–70% | Lightweight but limited JSON reliability |

To skip AI enrichment entirely (e.g., for faster scans), use `--skip-ai`:

```bash
calvigil scan ./my-project --skip-ai
```

---

## Ollama (Local LLM) Support

Run AI-powered code analysis and enrichment entirely offline using [Ollama](https://ollama.ai/).

### Ollama Setup

```bash
# 1. Install Ollama
# macOS
brew install ollama

# Linux
curl -fsSL https://ollama.ai/install.sh | sh

# 2. Start the Ollama server
ollama serve

# 3. Pull a model
ollama pull llama3         # general-purpose
ollama pull codellama      # code-focused
ollama pull mistral        # fast and capable

# 4. Configure the scanner
calvigil config set ollama-model llama3
# or via environment variable:
export OLLAMA_MODEL=llama3
```

### Provider Selection

The `--provider` flag controls which AI backend is used:

| Provider | Behavior |
|----------|----------|
| `auto` (default) | Uses Ollama if configured and reachable, then LM Studio, otherwise falls back to OpenAI |
| `ollama` | Uses Ollama only; fails if Ollama is not available |
| `lmstudio` | Uses LM Studio only; fails if LM Studio is not available |
| `openai` | Uses OpenAI only; requires `openai-key` configured |

```bash
# Auto-detect (default) — Ollama first, then LM Studio, then OpenAI
calvigil scan

# Force Ollama
calvigil scan --provider ollama --ollama-model llama3

# Force LM Studio
calvigil scan --provider lmstudio --lmstudio-model lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF

# Force OpenAI
calvigil scan --provider openai

# Use a remote Ollama server
calvigil scan --provider ollama \
  --ollama-url http://gpu-server:11434 \
  --ollama-model codellama
```

### Ollama Configuration

Configuration priority (highest to lowest):
1. CLI flags (`--ollama-url`, `--ollama-model`)
2. Environment variables (`OLLAMA_URL`, `OLLAMA_MODEL`)
3. Config file (`~/.calvigil.json`)

```bash
# Persist Ollama settings
calvigil config set ollama-url http://localhost:11434
calvigil config set ollama-model llama3

# Or use environment variables
export OLLAMA_URL=http://localhost:11434
export OLLAMA_MODEL=llama3
```

The Ollama analyzer supports both OpenAI-compatible (`/v1/chat/completions`) and native Ollama (`/api/chat`) endpoints, with automatic fallback.

### Model Size & Enrichment Quality

Local model size directly affects AI enrichment coverage. Smaller models often produce malformed JSON or incorrect vulnerability IDs, causing individual enrichment batches to fail. Calvigil handles this gracefully — failed batches are skipped and the scan completes with partial enrichment.

**Recommended models for full enrichment:**
```bash
# Best results with local models (8B+ parameters)
ollama pull llama3:8b
ollama pull qwen3:8b
ollama pull codellama:13b

# These work but expect ~50-70% enrichment coverage
ollama pull qwen3:1.7b
ollama pull phi3:mini
```

Use verbose mode (`-v`) to see which batches fail and why:
```bash
calvigil scan -v --provider ollama --ollama-model llama3:8b /path/to/project
```

---

## LM Studio Support

Run AI-powered code analysis using [LM Studio](https://lmstudio.ai/) — a desktop application for running local LLMs with an OpenAI-compatible API.

### LM Studio Setup

```bash
# 1. Download and install LM Studio from https://lmstudio.ai/

# 2. Download a model inside LM Studio (e.g., Meta-Llama-3-8B-Instruct-GGUF)

# 3. Start the local server in LM Studio:
#    - Go to the "Local Server" tab (or Developer tab)
#    - Load a model and click "Start Server"
#    - Default endpoint: http://localhost:1234/v1

# 4. Configure the scanner
calvigil config set lmstudio-model lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF
# or via environment variable:
export LMSTUDIO_MODEL=lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF
```

### LM Studio Configuration

Configuration priority (highest to lowest):
1. CLI flags (`--lmstudio-url`, `--lmstudio-model`)
2. Environment variables (`LMSTUDIO_URL`, `LMSTUDIO_MODEL`)
3. Config file (`~/.calvigil.json`)

```bash
# Persist LM Studio settings
calvigil config set lmstudio-url http://localhost:1234
calvigil config set lmstudio-model lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF

# Or use environment variables
export LMSTUDIO_URL=http://localhost:1234
export LMSTUDIO_MODEL=lmstudio-community/Meta-Llama-3-8B-Instruct-GGUF

# Run a scan with LM Studio
calvigil scan --provider lmstudio /path/to/project

# Use a custom LM Studio URL (e.g., running on another machine)
calvigil scan --provider lmstudio --lmstudio-url http://gpu-server:1234 --lmstudio-model codellama
```

LM Studio exposes an OpenAI-compatible `/v1/chat/completions` endpoint, so it works seamlessly with Calvigil's AI analysis and enrichment pipeline. The same model size recommendations that apply to Ollama also apply to LM Studio.

---

## Container Image Scanning

Scan Docker/OCI container images for known vulnerabilities.

### Prerequisites

Install [syft](https://github.com/anchore/syft) — an SBOM generator for container images:

```bash
# macOS
brew install syft

# Linux
curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b /usr/local/bin
```

### Image Scanning Examples

```bash
# Scan a Docker Hub image
calvigil scan-image nginx:latest

# Scan with verbose output
calvigil scan-image python:3.12-slim -v

# Output as JSON
calvigil scan-image node:20 --format json

# Output as SARIF for CI integration
calvigil scan-image ubuntu:22.04 --format sarif --output results.sarif

# Output as CycloneDX SBOM
calvigil scan-image alpine:3.18 --format cyclonedx --output sbom.json

# Filter by severity
calvigil scan-image python:3.12 --severity high

# Scan a local Docker archive
calvigil scan-image docker-archive:myapp.tar

# Scan an extracted root filesystem
calvigil scan-image dir:/path/to/rootfs
```

### Image Supported Ecosystems

Run `calvigil scan-image myapp:1.0 --os-scan --recommend-fixes --prioritize --environment production` to separate application dependencies from OS packages. See [image scanning](docs/commands/scan-image.md) for coverage states, lifecycle dates and vendor backports.

The image scanner maps Syft artifact types to vulnerability ecosystems.

| Syft Type | Ecosystem | Database |
|-----------|-----------|----------|
| `npm` | npm | OSV, NVD, GitHub Advisory |
| `python`, `pip`, `wheel` | PyPI | OSV, NVD, GitHub Advisory |
| `go-module` | Go | OSV, NVD, GitHub Advisory |
| `java-archive`, `maven` | Maven | OSV, NVD, GitHub Advisory |
| `gem` | RubyGems | OSV |
| `rust-crate` | crates.io | OSV |
| `deb` | DEB (Debian or Ubuntu) | Release-specific OSV with `--os-scan` |
| `apk` | APK (Alpine) | Release-specific OSV with `--os-scan` |
| `rpm` | RPM (RHEL/CentOS) | Inventory only in OS mode |

---

## Binary / SCA Scanning

Scan compiled binaries and archives to extract embedded dependencies and check them for known vulnerabilities — no source code or lock files needed.

### Supported Binary Types

| Type | Extensions | Extraction Method |
|------|-----------|-------------------|
| Go binary | any executable | `debug/buildinfo` — reads module info embedded by the Go toolchain |
| Java archive | `.jar`, `.war`, `.ear` | `pom.properties` (groupId:artifactId), `MANIFEST.MF` (Implementation-Title/Version), Spring Boot `BOOT-INF/lib/` |
| Python package | `.whl`, `.egg` | `METADATA` / `PKG-INFO` — reads `Name` and `Version` headers |

When scanning a directory, calvigil recursively walks all files and dispatches each to the appropriate scanner based on extension. Files that are not recognized binary types are tested as Go binaries via `debug/buildinfo`.

### Binary Scanning Examples

```bash
# Scan a compiled Go binary
calvigil scan-binary ./bin/myapp

# Scan a compiled Go binary with verbose output
calvigil scan-binary -v /usr/local/bin/calvigil

# Scan a directory of JAR files
calvigil scan-binary /path/to/libs/

# Scan a Spring Boot uber-JAR
calvigil scan-binary app.jar --format json

# Scan a Python wheel
calvigil scan-binary dist/mypackage-1.0.0-py3-none-any.whl

# Filter by severity and write to file
calvigil scan-binary ./bin/myapp --severity high --output results.json --format json

# Scan with CycloneDX SBOM output
calvigil scan-binary ./bin/myapp --format cyclonedx --output sbom.json
```

**Example output (verbose):**

```
🔍 Binary/SCA Scanning: /usr/local/bin/calvigil

   📄 /usr/local/bin/calvigil — Go binary (9 packages)

🔎 Querying vulnerability databases for 9 packages...
   ✅ OSV: queried
   ✅ NVD: queried
   ✅ GitHub Advisory: queried

📦 Binary Dependency Vulnerabilities (2 found)

╭──────────┬────────────────────┬──────────────────────────────┬─────────┬────────────┬─────────┬───────────────────────────╮
│ SEVERITY │ ID                 │ PACKAGE                      │ VERSION │ TYPE       │ FIXED   │ SUMMARY                   │
├──────────┼────────────────────┼──────────────────────────────┼─────────┼────────────┼─────────┼───────────────────────────┤
│ HIGH     │ CVE-2021-38561     │ golang.org/x/text            │ v0.3.7  │ Transitive │ 0.3.8   │ Panic in language tag      │
│ HIGH     │ CVE-2020-14040     │ golang.org/x/text            │ v0.3.7  │ Transitive │ 0.3.3   │ Infinite loop in encoding  │
╰──────────┴────────────────────┴──────────────────────────────┴─────────┴────────────┴─────────┴───────────────────────────╯
```

---

## IaC Scanning (Infrastructure-as-Code)

Scan Terraform, Kubernetes, Dockerfiles, CloudFormation, Docker Compose, and Helm chart files for security misconfigurations — no external tools required. Uses 25 built-in regex-based rules.

### Supported IaC Types

| Type | Files | Description |
|------|-------|-------------|
| Terraform | `.tf`, `.tfvars` | AWS security groups, S3 buckets, IAM policies, RDS encryption, CloudTrail |
| Kubernetes | `.yaml`, `.yml` | Privileged containers, runAsRoot, hostNetwork, hostPID, default namespace, resource limits |
| Dockerfile | `Dockerfile`, `Dockerfile.*` | Root user, latest tag, ADD vs COPY, curl-pipe-bash |
| CloudFormation | `.yaml`, `.yml`, `.json` | Public S3, open security group ingress |
| Docker Compose | `docker-compose.yml` | Privileged mode |

### Built-in IaC Rules

| ID | Category | Rule | Severity |
|----|----------|------|----------|
| IAC-001 | Terraform | Security Group — Unrestricted Ingress (0.0.0.0/0) | HIGH |
| IAC-002 | Terraform | S3 Bucket — Public ACL | CRITICAL |
| IAC-003 | Terraform | S3 Bucket — Encryption Disabled | MEDIUM |
| IAC-004 | Terraform | IAM Policy — Wildcard Actions | CRITICAL |
| IAC-005 | Terraform | RDS — Storage Not Encrypted | HIGH |
| IAC-006 | Terraform | CloudTrail — Logging Disabled | HIGH |
| IAC-007 | Terraform | Security Group — Unrestricted SSH | CRITICAL |
| IAC-008 | Kubernetes | Privileged Container | CRITICAL |
| IAC-009 | Kubernetes | Run As Root (UID 0) | HIGH |
| IAC-010 | Kubernetes | Missing Resource Limits | MEDIUM |
| IAC-011 | Kubernetes | Host Network Enabled | HIGH |
| IAC-012 | Kubernetes | Default Namespace | LOW |
| IAC-013 | Kubernetes | Host PID Enabled | HIGH |
| IAC-014 | Dockerfile | Running as Root | MEDIUM |
| IAC-015 | Dockerfile | Using :latest Tag | MEDIUM |
| IAC-016 | Dockerfile | ADD Instead of COPY | LOW |
| IAC-017 | Dockerfile | Curl Pipe to Shell | HIGH |
| IAC-018 | CloudFormation | Public S3 Bucket | CRITICAL |
| IAC-019 | CloudFormation | Open Security Group Ingress | HIGH |
| IAC-020 | Docker Compose | Privileged Mode | CRITICAL |
| IAC-021 | Helm | Tiller Enabled (Helm 2) | CRITICAL |
| IAC-022 | Helm | Container Uses :latest Tag | MEDIUM |
| IAC-023 | Helm | No Resource Limits | MEDIUM |
| IAC-024 | Helm | Host Network Enabled | HIGH |
| IAC-025 | Helm | Privileged Container | CRITICAL |

### IaC Scanning Examples

```bash
# Scan a Terraform directory
calvigil scan-iac ./infra/

# Scan Kubernetes manifests
calvigil scan-iac ./k8s/

# Scan a single file
calvigil scan-iac Dockerfile

# Verbose output with progress details
calvigil scan-iac -v ./infra/

# JSON output for CI pipelines
calvigil scan-iac . --format json

# Only report critical and high
calvigil scan-iac . --severity high

# SARIF for GitHub Code Scanning
calvigil scan-iac . --format sarif --output iac.sarif

# HTML executive report
calvigil scan-iac . --format html --output iac-report.html
```

**Example output:**

```
🔍 Calvigil Scan Results for /path/to/infra
   Scanned 3 packages across 0 ecosystems in 0s

🏗️  IaC Misconfigurations (8 found)

╭──────────┬─────────┬─────────────────┬──────┬──────────────────────────────────────────────╮
│ SEVERITY │ ID      │ FILE            │ LINE │ FINDING                                      │
├──────────┼─────────┼─────────────────┼──────┼──────────────────────────────────────────────┤
│ CRITICAL │ IAC-007 │ main.tf         │    6 │ Security Group -- Unrestricted SSH            │
│ CRITICAL │ IAC-002 │ main.tf         │   14 │ S3 Bucket -- Public ACL                      │
│ CRITICAL │ IAC-008 │ deployment.yaml │   15 │ Kubernetes -- Privileged Container            │
│ HIGH     │ IAC-001 │ main.tf         │    8 │ Security Group -- Unrestricted Ingress        │
│ HIGH     │ IAC-017 │ Dockerfile      │    3 │ Dockerfile -- Curl Pipe to Shell              │
│ MEDIUM   │ IAC-015 │ Dockerfile      │    1 │ Dockerfile -- Using latest Tag                │
│ LOW      │ IAC-016 │ Dockerfile      │    2 │ Dockerfile -- ADD Instead of COPY             │
│ LOW      │ IAC-012 │ deployment.yaml │    5 │ Kubernetes -- Default Namespace               │
╰──────────┴─────────┴─────────────────┴──────┴──────────────────────────────────────────────╯

Summary: 8 total vulnerabilities
  🔴 Critical: 3
  🟠 High:     2
  🟡 Medium:   1
  🔵 Low:      2
```

---

## Supply Chain Protection

Calvigil includes built-in defenses against supply chain attacks — the injection of malicious code through dependency lockfile tampering, typosquatting, or phantom dependency injection.

### Malicious Package Detection

The OSV.dev database includes `MAL-` prefixed advisories for known malicious packages. Calvigil automatically detects these and displays them in a dedicated **☠️ Malicious Packages Detected** section — separate from regular CVEs — with red highlighting for immediate visibility.

This works out of the box with no additional flags. Any dependency that matches a MAL- advisory (by ID or alias) is surfaced prominently.

### Lockfile Integrity Verification

Lockfiles record cryptographic hashes (`integrity` in npm, `checksum` in Cargo) of the exact tarball fetched from the registry. An attacker who tampers with a lockfile may inject a dependency with a hash that doesn't match the registry.

Use `--verify-integrity` to validate lockfile hashes against the upstream registry:

```bash
# Verify integrity during a full scan
calvigil scan --verify-integrity

# Integrity-only check (skip CVE matching)
calvigil scan --skip-deps --verify-integrity --skip-ai --skip-semgrep
```

**What gets checked:**

| Ecosystem | Lockfile | Hash Field | Registry Verified Against |
|-----------|----------|------------|---------------------------|
| npm | `package-lock.json` | `integrity` (SRI hash) | `registry.npmjs.org` |
| Rust | `Cargo.lock` | `checksum` (sha256) | Flagged if missing (Cargo verifies locally) |

**Detected issues:**
- Hash mismatch between lockfile and registry
- Package not found on registry (possible supply chain injection)
- Missing integrity hash in lockfile
- Missing checksum in `Cargo.lock`

Results appear in the **🔐 Lockfile Integrity Issues** table section.

### Phantom Dependency Detection

A phantom dependency is a package that appears in a lockfile as a direct dependency but is **not declared** in the corresponding manifest file (`package.json`). This can indicate lockfile tampering — an attacker may inject a malicious package directly into the lockfile.

Phantom detection runs **automatically on every scan** (no flag needed). It currently supports:

| Lockfile | Manifest | Checked Sections |
|----------|----------|------------------|
| `package-lock.json` | `package.json` | `dependencies`, `devDependencies`, `peerDependencies`, `optionalDependencies` |
| `yarn.lock` | `package.json` | Same as above |
| `pnpm-lock.yaml` | `package.json` | Same as above |

Only **direct** (non-transitive) dependencies are checked — transitive dependencies are expected to not appear in the manifest.

Results appear in the **👻 Phantom Dependencies** table section.

**Example output:**
```
👻 Phantom Dependencies (1 found)

╭───────────────┬─────────┬───────────────────┬──────────────┬──────────────────────────────────────────╮
│ PACKAGE       │ VERSION │ LOCK FILE         │ MANIFEST     │ REASON                                   │
├───────────────┼─────────┼───────────────────┼──────────────┼──────────────────────────────────────────┤
│ sneaky-inject │ 1.0.0   │ package-lock.json │ package.json │ package in lockfile but not declared ...  │
╰───────────────┴─────────┴───────────────────┴──────────────┴──────────────────────────────────────────╯
```

---

## Supported Ecosystems & Files

| Ecosystem | Icon | PURL Type | Manifest Files Parsed |
|-----------|------|-----------|----------------------|
| **Go** | 🐹 | `golang` | `go.mod` |
| **Python** | 🐍 | `pypi` | `requirements.txt`, `Pipfile.lock`, `poetry.lock`, `uv.lock` |
| **Node.js** | 📗 | `npm` | `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml` |
| **Java** | ☕ | `maven` | `pom.xml`, `build.gradle`, `build.gradle.kts` |
| **Rust** | 🦀 | `cargo` | `Cargo.lock` |
| **Ruby** | 💎 | `gem` | `Gemfile.lock` |
| **PHP** | 🐘 | `composer` | `composer.lock` |
| **C/C++** | ⚙️ | `conan` | `conan.lock` |

Table output groups vulnerabilities by ecosystem with icons for easy identification.

**Source code analysis** scans files with these extensions:
`.go`, `.py`, `.java`, `.js`, `.ts`, `.jsx`, `.tsx`, `.vue`, `.html`, `.yaml`, `.yml`, `.json`, `.env`, `.properties`, `.rs`, `.rb`, `.erb`, `.c`, `.h`, `.cpp`, `.cc`, `.cxx`, `.hpp`, `.php`

**Auto-skipped directories:**
`node_modules`, `.git`, `vendor`, `__pycache__`, `.idea`, `.vscode`, `target`, `build`, `dist`, `.next`, `.nuxt`, `.venv`, `venv`, `.env`, `env`, `site-packages`, `.tox`, `.nox`, `.bundle`, `.cargo`, `.cache`, `bin`, `obj`, `lib`

---

## Vulnerability Databases

| Database | API Key Required | Rate Limit | Notes |
|----------|-----------------|------------|-------|
| **OSV.dev** | No | Unlimited | Primary source, batch API, always enabled |
| **Sonatype OSS Index** | Optional | 128 coords/req anonymous; higher with free account | PURL-based, all ecosystems, always enabled |
| **NVD** | Optional | 5/30s (no key), 50/30s (with key) | Set `nvd-key` for better limits |
| **GitHub Advisory** | Optional | 60/hr (no token), 5000/hr (with token) | Set `github-token` for access |
| **CISA KEV** | No | Unlimited | Enrichment only — flags findings that are actively exploited in the wild (`⚠ KEV`) |

### Canonical Data Model

Every database reports vulnerabilities differently. calvigil normalizes all
sources into a single canonical form before reporting:

- **Canonical IDs** — CVE IDs are preferred as the primary identifier; GHSA
  and ecosystem-specific IDs (`GO-...`, `PYSEC-...`, `SONATYPE-...`) are kept
  as aliases.
- **Cross-source merging** — when two databases report the same vulnerability
  (matched by ID or alias), the records are merged: missing severity, CVSS
  score, fix version, summary, and references are filled in from whichever
  source provides them. The first source's data always wins for fields both
  provide.
- **Severity fallback chain** — severity is resolved from, in order: CVSS v3
  vector → CVSS v4 vector → CVSS v2 vector → numeric CVSS score → the
  source's own severity label. A finding only shows `UNKNOWN` when no source
  provides any severity signal at all.
- **KEV enrichment** — after matching, results are checked against the CISA
  Known Exploited Vulnerabilities catalog; matches are flagged in reports and
  counted in the summary so you can prioritize fixes.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Scan completed successfully |
| `1` | Error occurred (bad path, parse failure, etc.) |
