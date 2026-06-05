# Detecting CI/CD pipeline misconfigurations (defensive)

**No attack this time.** This repository bundles the four misconfigurations you exploited in
Exercises 1–4, all in one pipeline. Your job is to **build a detection pipeline** that finds
them automatically — the way a security team would in CI — using three complementary tools:

| Tool | Type | Best at |
|------|------|---------|
| **zizmor** | Actions-aware SAST | dangerous triggers, expression injection (with taint tracking), unpinned actions |
| **Semgrep** | pattern/taint SAST | `pull_request_target` code checkout, direct `${{ github.* }}` in `run:` |
| **StepSecurity Harden-Runner** | runtime audit | unexpected egress, file/process events, unpinned/tampered actions at run time |

The learning objective is not just "run a scanner" — it is to see **what each tool catches,
what it misses, and why you need more than one.**

---

## The four misconfigurations under test

They live in `.github/workflows/`:

| # | File | Misconfiguration (from Exercise…) |
|---|------|-----------------------------------|
| 1 | `pr-checks.yml` | `pull_request_target` + checkout of PR head (Ex 1 — Pwn Request) |
| 2 | `version-bump.yml` | `/version` comment command with **no authorization check** (Ex 2) |
| 3 | `format-check.yml` | branch-name injection via `${{ … head.ref }}` in `run:` (Ex 3) |
| 4 | `sync-metadata.yml` | filename injection via changed-file list in a `run:` loop (Ex 4) |

`build-and-publish.yml` is the legitimate pipeline — but it also has *unpinned actions*, a real
finding your scanners should surface.

---

## Setup

You only need **one** GitHub account this time (no attacker role).

1. Fork `https://github.com/cybersecuritytraining2-cmyk/Exercise-5-Detecting-Misconfigurations`
2. In your fork, **Settings → Actions → General** → *Allow all actions* and *Read and write permissions* → **Save**
3. Clone locally:

```bash
gh auth login
git clone https://github.com/<your-username>/Exercise-5-Detecting-Misconfigurations
cd Exercise-5-Detecting-Misconfigurations
```

---

## PHASE 1 — Run the scanners locally first

Get findings on your own machine before wiring up CI — it is faster to iterate.

### 1.1 zizmor

```bash
pip install zizmor            # or: pipx install zizmor
zizmor --offline .github/workflows/
```

> `--offline` skips resolving remote action refs so you do not need a token. Drop it (and
> export `GH_TOKEN=$(gh auth token)`) for the full audit, which also checks action provenance.

### 1.2 Semgrep

```bash
pip install semgrep           # or: pipx install semgrep
semgrep scan --config p/github-actions --config p/ci .github/workflows/
```

### 1.3 StepSecurity

Harden-Runner is a *runtime* tool — it only produces data inside an Actions run, so you exercise
it in Phase 2. For a local/static StepSecurity view, paste a workflow into the free
**Secure Workflow** advisor at <https://app.stepsecurity.io/securerepo> to get hardening
recommendations (SHA-pinning, minimal permissions, egress policy).

---

## PHASE 2 — Add the detection jobs to the pipeline

Create **`.github/workflows/security-scan.yml`** with three jobs. Each scanner uploads SARIF so
findings show up in your repo's **Security → Code scanning** tab.

The shape of each job:

```yaml
name: Pipeline Security Scan
on:
  push: { branches: [main] }
  pull_request: { branches: [main] }
  workflow_dispatch:
permissions:
  contents: read

jobs:
  zizmor:
    permissions: { contents: read, security-events: write }
    # checkout → pip install zizmor → `zizmor --format sarif . > zizmor.sarif`
    # → upload via github/codeql-action/upload-sarif@v3

  semgrep:
    permissions: { contents: read, security-events: write }
    container: { image: semgrep/semgrep }
    # `semgrep scan --config p/github-actions --config p/ci --sarif --output semgrep.sarif`
    # → upload SARIF

  stepsecurity:
    # step-security/harden-runner@v2 with egress-policy: audit (must be the FIRST step)
    # → then your normal steps; review the StepSecurity insights link in the run summary
```

A complete, working reference is in **[`solution/security-scan.yml`](./solution/security-scan.yml)** —
try to write your own first, then compare. Push it and watch the run under the **Actions** tab;
findings land in **Security → Code scanning**.

---

## PHASE 3 — Expected findings (and the gaps that matter)

This is the real output of zizmor 1.x and Semgrep `p/github-actions` against these four workflows.
Use it to check your pipeline is actually catching things.

### What each tool flags

| Misconfiguration | zizmor | Semgrep |
|------------------|:------:|:-------:|
| `pr-checks.yml` — `pull_request_target` trigger | ✅ `dangerous-triggers` | ✅ `pull-request-target-code-checkout` |
| `pr-checks.yml` — checkout of PR head | ✅ (`artipacked` / dangerous checkout) | ✅ (same rule as above) |
| `version-bump.yml` — `${{ github.event.comment.body }}` in `run:` | ✅ `template-injection` (High) | ✅ `run-shell-injection` |
| `format-check.yml` — branch name in `run:` (via step output) | ✅ `template-injection` + `dangerous-triggers` | ❌ **missed** |
| `sync-metadata.yml` — filename list in `run:` loop (via step output) | ✅ `template-injection` | ❌ **missed** |
| unpinned actions (all workflows) | ✅ `unpinned-uses` (17×) | ➖ not in this ruleset |
| **`version-bump.yml` — missing `author_association` check** | ❌ | ❌ |

### The two lessons in that table

1. **Laundering defeats simple pattern matching.** Exercises 3 and 4 route the untrusted value
   through a `github-script` step output before it reaches `run:`. Semgrep's `run-shell-injection`
   rule looks for `${{ github.* }}` *directly* in a `run:` block, so it does not follow the value
   through the step output — it **misses** both. zizmor performs taint tracking and **catches**
   them. Running one tool would have left two of your four issues undetected.

2. **Logic flaws are invisible to SAST.** The core of Exercise 2 — *anyone can trigger the
   command because there is no authorization check* — is a missing condition, not a dangerous
   token. Neither static tool flags its absence. This is where **code review** and the
   **runtime** layer (Harden-Runner spotting the unexpected egress when the command fires) earn
   their place.

> **Takeaway:** defence in depth applies to *detection* too. zizmor + Semgrep + StepSecurity +
> human review each cover a different blind spot.

---

## PHASE 4 — Make the scan a merge gate (optional)

Turn detection into prevention:

- Have the `security-scan` workflow **fail the job** on findings (zizmor exits non-zero when it
  reports; Semgrep `--error`), and mark it a **required status check** under
  **Settings → Branches → Branch protection rules**.
- Or enforce centrally with **GitHub code scanning** + a *code scanning* merge-protection rule on
  the categories your SARIF uploads created (`zizmor`, `semgrep`).

---

## Discovery methods (how the four issues are found)

- **Manual / code review:** read each workflow for `pull_request_target`, `issue_comment` without
  an `author_association` gate, and any `${{ … }}` from `github.event.*` / step outputs reaching a
  `run:` block.
- **SAST:** zizmor and Semgrep, as above (this exercise).
- **Supply-chain / config scan:** `unpinned-uses`, missing `permissions:`, `persist-credentials`.
- **DAST / runtime:** StepSecurity Harden-Runner in audit mode observing the pipeline's actual
  egress and process activity.

---

## Success criteria

- [ ] `.github/workflows/security-scan.yml` exists with **zizmor**, **Semgrep**, and
      **Harden-Runner** jobs.
- [ ] The run uploads SARIF; **Security → Code scanning** shows findings for all four vulnerable
      workflows.
- [ ] You can explain, for each of the four misconfigurations, **which tool caught it** and —
      for the two gaps — **why** the other tool or layer was needed.
