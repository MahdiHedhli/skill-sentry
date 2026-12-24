# Skill Sentry roadmap

**Working product name:** Skill Sentry
**Last updated:** 2026-12-23

The first useful result is a reviewable report about a specific bundle and revision. A broad feature list is less valuable than reliable coverage accounting and a scanner that leaves untrusted code inert.

## M0: initial native baseline

**Status: published as an initial alpha on 2026-12-23.** Hosted verification, the real pinned Cisco smoke, the initial upstream check, and Pages deployment passed. A live browser URL scan found the inert marker in a bundled dependency with no coverage gaps. See the [validation record](VALIDATION.md) for the tested revision, evidence and remaining limits.

### Scope

- Python CLI for local directories, individual files, supported archives, and public GitHub sources.
- Complete discovery within scanner-owned limits, including hidden directories, `.git` contents, `node_modules`, and `vendor`.
- Bounded ZIP and uncompressed TAR inspection without extracting target-controlled paths to disk; other compressed formats remain explicit gaps.
- Validation of traversal, links, device entries, duplicate canonical paths, and path conflicts.
- Eight initial static native rules with evidence paths, locations, and remediation guidance.
- Immutable GitHub revision resolution and acquisition error reporting.
- JSON and text reports with explicit inventory, findings, gaps, limits, and qualified verdicts.
- A static public GitHub browser page with its own visible scope and coverage limits, plus local file selection that always retains a filesystem inventory limitation. The browser does not expand archives.
- An explicit optional Cisco adapter, with a pinned upstream and documented prerequisites.

### Release gates

1. Confirm no target commands, imports, hooks, or installation steps run during native scanning.
2. Pass inert positive and benign fixtures for native rules and dependency-directory coverage.
3. Pass archive and filesystem safety regressions, including cumulative nested limits.
4. Pass source validation and immutable-revision tests without fetching target-embedded URLs.
5. Verify incomplete scans cannot become successful CI results or a browser safety badge.
6. Verify target strings remain inert in JSON, terminal, and browser output.
7. Record optional-engine availability, actual tested scope, and unresolved limitations.

Passing M0 establishes a bounded initial tool. It does not establish measured campaign recall, general malicious-skill detection, or endpoint recovery capability.

## M1: strengthen the baseline and evaluation

**Status: planned after M0.**

Build a versioned, inert regression corpus covering instruction lures, bundled helper patterns, spoofed package identity, benign setup scripts, and historical campaign indicators. Each case should identify its expected finding or expected coverage gap. Record which files and bytes each engine examines.

Add tests for alternate encodings, unusual path forms, large outputs, interrupted reads, unsupported formats, and malformed source metadata. Prioritize cases found during independent review rather than adding tests that merely repeat implementation details.

Add provenance comparisons between a scanned revision and the revision an operator intends to install. Extend package integrity checks only where a trustworthy reference artifact and a clear comparison scope are available. A clean registry name alone is insufficient.

**Acceptance:** published scope and limitations match observed behavior; regression results include false-positive controls; no undocumented excluded paths; no claim of accuracy without an evaluation method.

## M2: optional analyzer integration

**Status: Cisco adapter is part of the initial project; broader evaluation is planned.**

The Cisco adapter remains a separate engine boundary. Keep the native inventory and coverage model authoritative, retain engine-specific findings, and expose adapter errors or unsupported files. Review the upstream's enabled analyzers and any content-transfer behavior before adding new modes.

Evaluate a NVIDIA-based analyzer only after its repository, license, supported inputs, deployment requirements, and data flow have been reviewed. Do not label it implemented or imply local inference until those properties are verified and tested.

Add model-assisted analysis as an explicit option, if useful. A model's interpretation cannot override a native acquisition failure or convert incomplete coverage into a clean result. Untrusted target instructions must not gain tool access through the analyzer.

**Acceptance:** immutable engine pins, documented configuration, timeout and failure behavior, scoped comparison results, and a clear distinction between local processing and hosted services.

## M3: integration into review and installation workflows

**Status: planned.**

Provide CI examples that fail on incomplete inspection and separate blocking policy from raw findings. Add stable schema compatibility checks, machine-readable coverage summaries, and an evidence-preserving review workflow.

Evaluate pre-install gates and agent integrations after their trust boundaries are explicit. A gate should inspect the exact proposed content and revision, and should not install the content merely to inspect it. User approval of a report should apply to that content identity, not to all future updates of the source.

**Acceptance:** reproducible source identity, clear policy decisions, no implicit installation, and failures that remain visible to the caller.

## M4: full hosted service

**Status: planned; no hosted scanner is part of the initial static page.**

A hosted service would require more than moving the CLI behind an HTTP endpoint. Define tenant isolation, authentication, consent for private content, storage retention, deletion, quotas, job cancellation, audit logging, and credential handling first. Review SSRF defenses, DNS and redirect handling, archive isolation, and abuse controls for the server environment.

Public GitHub URL support can be expanded only through a separate source-policy review. Arbitrary URLs, private repository tokens, uploads, and remote payload retrieval are not implied by the initial interface.

**Acceptance:** a separate threat model, tested isolation and data handling, operating limits, and a release decision based on evidence. The static page must continue to identify its own capabilities accurately.

## Weekly upstream maintenance

Dependabot proposes dependency and GitHub Action updates weekly. The current engine release watch writes a review summary and retained artifact; it does not automatically open, merge, or publish an engine update. Maintainers use that evidence to prepare a pinned upstream update PR. Such a proposal must include the old and new immutable revision, upstream release notes or relevant changes, dependency and license differences, and any changes to exclusions, execution behavior, network access, or report contracts.

Before adoption, run the safety and detection regression corpus, review benign-control changes, and check adapter compatibility. Preserve old evidence for comparison. A failed or missing test is a reason to leave the update proposed, not to suppress the test or relax a gate.

There is no automatic merge, release, or publication step. Emergency fixes may use an expedited review, but still require a pinned source and the relevant safety gates.

## Explicitly deferred

- Malware detonation or execution of target setup steps.
- Claims that a no-findings result establishes safety.
- Automatic incident-response remediation or deletion of installed skills.
- Scanning private repositories or sending target content to hosted analyzers without an explicit, documented workflow.
- Automatic tracking of mutable upstream branches in production.
- A claim of parity between the browser baseline, native engine, Cisco, and future model-based analyzers before a scoped evaluation.
