---
title: scan-image
layout: default
parent: Commands
nav_order: 2
---

# calvigil scan-image
{: .no_toc }

Scan Docker/OCI container images for known vulnerabilities.
{: .fs-5 .fw-300 }

<details open markdown="block">
  <summary>Table of contents</summary>
  {: .text-delta }
1. TOC
{:toc}
</details>

---

## Usage

```bash
calvigil scan-image [flags] <image-reference>
```

## Prerequisites

Install [Syft](https://github.com/anchore/syft/releases) on `PATH`. Verify the release checksum or use `brew install syft` on macOS. The standard Calvigil container keeps Syft optional. For a local archive, supply Syft and the archive as read-only mounts. A Docker socket is unnecessary for archive scans.

## Distribution-aware scanning

```bash
calvigil scan-image myapp:1.0 --os-scan --recommend-fixes
calvigil scan-image docker-archive:image.tar --os-scan --offline -f json -o inventory.json
calvigil scan-image dir:/path/to/rootfs --os-scan --prioritize --environment production
```

`--os-scan` separates OS packages from application dependencies. Syft provides the distribution, release, architecture and binary inventory. The JSON report retains `package.version` for the installed binary, `origin` for the source name, `source_version` when available, `architecture` and `kind`. When Syft omits the image architecture Calvigil uses the OS package architecture or reports `mixed`.

| Distribution | Packages | Release-specific [OSV ecosystem](https://ossf.github.io/osv-schema/#affectedpackage-field) | Support policy |
| --- | --- | --- | --- |
| Debian | DEB | `Debian:12` | [Debian community LTS](https://www.debian.org/releases/) |
| Ubuntu | DEB | `Ubuntu:22.04:LTS` or `Ubuntu:26.10` | [Standard maintenance](https://ubuntu.com/about/release-cycle) and [interim releases](https://wiki.ubuntu.com/Releases) |
| Alpine | APK | `Alpine:v3.22` for 3.22.x | [Main repository support](https://alpinelinux.org/releases/) |

Calvigil queries OSV by distribution release, source package and full source revision. It falls back to the installed name or version when source metadata is absent. It compares Debian epochs, backports and Ubuntu revisions using Debian ordering and Alpine revisions using APK ordering. For example, a source fixed at `1:2.4-3deb12u2` covers a binary rebuilt from that revision with a `+b1` suffix. A fix from another release or source package cannot supply `fixed_in`. When a boundary is ambiguous, the scanner retains the OSV match without suggesting a version.

Application packages continue through the existing OSV, NVD and configured GitHub Advisory pipeline. Exact CVE enrichment can add missing scores. Generic keyword matching is excluded for OS packages in this mode. Without the new options the original matching path remains available.

### Interpret coverage and remediation

- `image_os.coverage` is `checked` when the scanner queried all inventoried OS packages, `partial` for mixed formats, `unsupported` for an unknown release or distribution, `no_packages` when no OS packages were inventoried, and `inventory_only` for a supported offline inventory. Inspect `os_packages`, `checked_packages`, `application_packages` and `errors` separately from the count of vulnerabilities. RPM is inventory only in OS mode.
- `lifecycle` is `supported`, `end_of_life` or `unknown`. The embedded table was reviewed on 18 December 2026. Dates include the last UTC day of support, using month end for month-only entries. It covers Debian 9–13, Alpine 3.16–3.25 and Ubuntu 16.04, 18.04 and 20.04–26.10. Paid extensions, architecture-specific exclusions and individual repository entitlements are outside this release-level signal. Update `internal/image/distribution.go` when vendors revise dates.
- `--recommend-fixes` implies `--os-scan`. It suggests a supported series from the same family for an expired base, or a refreshed base and rebuild when a vendor fix is known. Verify the resulting installed revisions with a rescan. The scanner does not guess a safe image tag or digest.
- `--offline` skips advisory calls. Use a local archive or directory to avoid registry pulls by Syft. Invalid or oversized inventories, unsuccessful OSV requests and incomplete advisory responses stop the scan. Syft has a five-minute timeout, 128 MiB output budget and 100,000-artifact limit. Distribution matching has a separate five-minute budget and a limit of 50,000 results.
- For a release that requires current OS coverage, save JSON and run `jq -e '.image_os.coverage == "checked" and .image_os.lifecycle == "supported"' image.json`. Coverage warnings alone do not change the CLI exit code.

## Flags

| Flag | Short | Default | Description |
| --- | --- | --- | --- |
| `--os-scan` | | false | Check release lifecycle and vendor advisories |
| `--recommend-fixes` | | false | Enable OS checks and base upgrade guidance |
| `--offline` | | false | Inventory and local lifecycle only |
| `--format` | `-f` | table | Output format |
| `--output` | `-o` | stdout | Output path |
| `--severity` | `-s` | all | Minimum displayed severity |
| `--prioritize` | | false | Add KEV, EPSS and context |
| `--environment` | | unknown | Deployment context |
| `--fail-on-priority` | | disabled | Fail at or above a priority |
| `--verbose` | `-v` | false | Progress on stderr |

See [release checks]({% link commands/release-checks.md %}) for priority rules and [CI integration]({% link ci-cd.md %}) for a workflow example.

## Supported image references

| Format | Example |
| --- | --- |
| Docker Hub | `nginx:latest` |
| Registry | `ghcr.io/org/image:tag` |
| Local archive | `docker-archive:image.tar` or `oci-archive:image.tar` |
| Directory | `dir:/path/to/rootfs` |

## Application package coverage

| Syft type | Ecosystem |
| --- | --- |
| `npm` | npm |
| `python`, `pip`, `wheel`, `egg` | PyPI |
| `go-module` | Go |
| `java-archive`, `maven`, `gradle` | Maven |
| `gem` | RubyGems |
| `rust-crate` | crates.io |
