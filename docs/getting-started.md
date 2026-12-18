---
title: Getting Started
layout: default
nav_order: 2
---

# Getting Started
{: .no_toc }

Install calvigil and run your first vulnerability scan in under 2 minutes.
{: .fs-5 .fw-300 }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

---

## Installation

### Install Script

Install the latest macOS or Linux release:

```bash
curl -fsSL https://raw.githubusercontent.com/Calsoft-Pvt-Ltd/calvigil/main/install.sh | sh
```

Pin a known release for CI or controlled developer workstations:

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

{: .warning }
> **macOS Gatekeeper:** If you see _"calvigil cannot be opened because Apple cannot verify it"_, run:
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

**Windows:**

Download `calvigil-<version>-windows-amd64.zip` from [Releases](https://github.com/Calsoft-Pvt-Ltd/calvigil/releases), extract, and add to your PATH.

### Docker

Use the official multi-architecture Docker image:

```bash
docker run --rm calsoftit/calvigil-oss:latest version
```

Scan the current repository:

```bash
docker run --rm \
  -v "$PWD:/work" \
  -v "$HOME/.calvigil:/home/calvigil/.calvigil" \
  calsoftit/calvigil-oss:latest scan /work --skip-ai --skip-semgrep
```

Use `calsoftit/calvigil-oss:latest` for the latest stable release, `edge` for
the latest `main` build, and `vX.Y.Z` or `X.Y.Z` for a pinned release. Optional
runtime tools such as Semgrep and Syft are not installed in the base image.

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

## Verify Installation

```bash
calvigil version
```

Expected output:
```
calvigil version 5.0.0 (go1.22.x)
```

---

## Your First Scan

Run a basic dependency vulnerability scan — no API keys needed:

```bash
calvigil scan /path/to/your/project
```

This will:
1. Detect project ecosystems (Go, Python, Node.js, etc.)
2. Parse all dependency lock files
3. Query OSV.dev, plus Sonatype OSS Index when credentials are configured
4. Check CISA KEV for actively exploited CVEs
5. Print a table of findings

### Example Output

```
🔍 Scanning /home/user/my-app ...

📂 Detecting project ecosystems...
   Found 2 manifest files across 2 ecosystems
   - package-lock.json (npm)
   - requirements.txt (Python)

📦 Parsing dependencies...
   Parsed 142 packages
   Total: 142 packages (28 direct, 114 transitive)

🔎 Querying vulnerability databases...
   Found 5 dependency vulnerabilities (3 merged from multiple sources)

┌──────────────────┬──────────────┬──────────┬─────────────────┬───────────┐
│ ID               │ Package      │ Severity │ Installed       │ Fixed In  │
├──────────────────┼──────────────┼──────────┼─────────────────┼───────────┤
│ CVE-2024-1234 ⚠ KEV │ lodash  │ CRITICAL │ 4.17.20         │ 4.17.21   │
│ CVE-2024-5678    │ express      │ HIGH     │ 4.17.1          │ 4.18.2    │
│ CVE-2024-9012    │ requests     │ MEDIUM   │ 2.28.0          │ 2.31.0    │
└──────────────────┴──────────────┴──────────┴─────────────────┴───────────┘

⚠️ Known exploited (CISA KEV): 1 — prioritize these fixes
```

---

## Next Steps

- [Configure API keys]({% link configuration.md %}) for NVD, GitHub Advisory, and OSS Index
- [Enable AI code analysis]({% link ai-analysis.md %}) with OpenAI, Ollama, or LM Studio
- [Choose an output format]({% link reporting.md %}) (JSON, SARIF, CycloneDX, HTML, PDF)
- [Integrate into CI/CD]({% link ci-cd.md %}) — GitHub Actions, GitLab, Bitbucket, Azure DevOps, GCP, Jenkins
- [Scan container images]({% link commands/scan-image.md %}) with `scan-image`
- [Scan IaC files]({% link commands/scan-iac.md %}) for misconfigurations
