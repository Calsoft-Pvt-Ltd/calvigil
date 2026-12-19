---
title: Release checks
layout: default
parent: Commands
nav_order: 8
---

# Release checks

Use a dependency cooldown before installing packages. Run prioritization after finding vulnerabilities. Both checks are opt-in. A failed policy writes the report before the CLI exits with status 1. Use JSON for the complete evidence and the separate `cooldown.pass` and `prioritization.pass` decisions.

## Check the age of locked dependencies

```bash
calvigil scan . --skip-ai --skip-semgrep --skip-deps \
  --minimum-package-age 72h --package-age-policy block \
  --format json --output cooldown.json
```

Run this command before `npm ci`, `pip install` or another installation step. It reads the inventory without executing package scripts. Here `--skip-deps` skips advisory matching and license lookups while retaining lockfile parsing for the age check. Omit it to run both checks together.

| Option | Behavior |
| --- | --- |
| `--minimum-package-age 72h` | Sets the minimum age for npm and Python releases. Supply a positive Go duration such as `30m` or `168h`. The check is disabled when omitted. |
| `--package-age-policy warn` | Default. Reports violations and returns success when the scan itself succeeds. |
| `--package-age-policy require-approval` | Returns `require_approval` and exits 1 for unresolved checks. Have an authorized reviewer approve a scoped exception and rerun the check. |
| `--package-age-policy block` | Returns `block_release` and exits 1 for unresolved checks. Use this mode without an exceptions file for a strict hold. |
| `--package-age-exceptions PATH` | Explicit path to a trusted JSON array of time-limited exceptions. No project file is discovered automatically. |

The check covers exact releases from `package-lock.json`, Yarn v1 `yarn.lock`, `pnpm-lock.yaml`, `Pipfile.lock`, `poetry.lock`, `uv.lock` and pinned `requirements.txt` entries. It uses the existing manifest parsers. Check inventory completeness for custom lock formats, private registries and local dependencies.

- The [npm registry](https://github.com/npm/registry/blob/main/docs/REGISTRY-API.md) receives package names and supplies `time[version]`. The [PyPI release API](https://docs.pypi.org/api/json/#get-a-release) receives normalized names and versions. Calvigil uses the newest file upload for that release so a later wheel observes the full hold.
- A release is `eligible` at or after publication time plus the minimum age. A younger release is `too_new`. Check `published_at` and `eligible_at` in the report.
- Unavailable, invalid and future dates, offline lookups and unverified version ranges are `unknown`. Unknown dates require the same review as young releases. An empty or incomplete inventory also triggers review. Review registry access before using public lookups with proprietary package names.
- The check uses up to six concurrent lookups for up to 20,000 distinct releases. Requests time out after 15 seconds and the lookup phase has a three-minute budget. Remaining lookups become unknown. An exceeded release limit stops the scan.

### Emergency exceptions

Keep approvals outside the untrusted checkout, for example in a protected CI file. Review the exact package, version, owner, justification and expiry before supplying the file. The reviewer controls the file. The scanner validates its contents and does not authenticate the reviewer.

```json
[
  {
    "ecosystem": "npm",
    "name": "@example/patch",
    "version": "1.4.2",
    "owner": "release-engineering",
    "justification": "Emergency fix approved in change 214",
    "expires_at": "2026-12-20T12:00:00Z"
  }
]
```

Use `npm` or `PyPI`. Expiry is an RFC 3339 timestamp. An exception expires at that instant. Exact matches can waive a young or unknown release while retaining its status and evidence. Malformed or duplicate exceptions stop the scan. The report includes approval metadata, so keep credentials out of this file.

```bash
calvigil scan . --minimum-package-age 72h --package-age-policy require-approval \
  --package-age-exceptions "$RUNNER_TEMP/approved-releases.json" \
  --skip-deps --skip-ai --skip-semgrep
```

## Prioritize findings across scan types

```bash
calvigil scan . --prioritize --environment production --fail-on-priority high
calvigil scan-binary ./bin/server --prioritize --environment staging
calvigil scan-image myapp:1.0 --os-scan --recommend-fixes --prioritize \
  --environment production --format json --output image.json
```

`--prioritize` enables one ranking policy for all three commands. `--environment` describes deployment exposure and accepts `production`, `staging`, `development` or `unknown` (default). It does not detect internet exposure. `--fail-on-priority` is optional and fails CI at or above the chosen band. The gate evaluates all findings before `--severity` filters the displayed rows. The report records how many findings it evaluated and the highest priority. A successful threshold check alone provides no assurance of inventory or feed completeness.

The priority labels follow Enterprise remediation rules in descending order. Original severity and CVSS remain available.

| Priority | First matching rule |
| --- | --- |
| `critical` | Known exploitation or critical severity |
| `high` | High severity or a current EPSS score of at least 0.70 |
| `medium` | Medium or unknown severity |
| `low` | Low severity |

Within a band, the score starts at the higher of CVSS times ten (rounded) and the severity baseline of 92, 78, 52, 24 or 45 for critical, high, medium, low or unknown. Add eight for known exploitation, five for EPSS at or above 0.70, four for a source reference, two for direct scope, four for production or one for staging, and two for an available fix. The score is capped at 100. An import shows a source reference. The vulnerable path may still be unused.

Calvigil checks CVE IDs and aliases against [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and sends batches of up to 50 CVE IDs to [FIRST EPSS](https://api.first.org/epss/). It selects the highest current probability across aliases. The scanner treats KEV data older than seven days and EPSS data older than 72 hours as stale. It preserves positive KEV evidence and excludes stale EPSS scores from ranking. The `risk` object gives dates, status (`current`, `missing`, `stale`, `offline` or `no_cve`), factors and recommended action. A missing score is distinct from zero.

Use `--offline` for local analysis without feed requests. Binary and image scans then produce inventory only. Syft can still retrieve remote images. The scanner's optional local thresholds run independently of Enterprise tenant rules. Use [push]({% link commands/push.md %}) to evaluate those rules against an unfiltered JSON report.

## Reports

JSON includes the optional `image_os`, `cooldown` and `prioritization` objects and finding-level `priority`, `epss_score` and `risk`. SARIF carries scan metadata under `runs[].properties` and ranking details in result properties. Table, HTML and PDF reports show policy decisions, review evidence and recommended actions. PDF shows the first 50 policy evidence entries. Use JSON for policy automation and full inventory details.
