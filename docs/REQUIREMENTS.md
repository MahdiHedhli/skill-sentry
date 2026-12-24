# Skill Sentry requirements

**Working product name:** Skill Sentry
**Initial release scope:** native baseline, CLI, static public GitHub review page
**Last updated:** 2026-12-22

## Product purpose

Skill Sentry inspects an agent skill or repository as untrusted data before someone lets an agent use it. It inventories the supplied bundle, reports known or suspicious patterns, records provenance, and explains what it could not inspect. It must never execute a target's instructions, imports, install hooks, build steps, or diagnostic scripts.

The primary users are developers reviewing a proposed skill, defenders checking existing installations, and maintainers adding a review gate to a repository. The initial product helps them answer three questions:

1. What bytes and revision were inspected?
2. What evidence needs investigation?
3. What remains outside the scan's coverage?

The initial baseline does not establish that a skill is safe. It does not determine whether an installed skill executed or whether a host was compromised.

## Release boundaries

| Component | Role in the initial project | Boundary |
| --- | --- | --- |
| Native Python engine | Initial implementation and default CLI engine | Bounded inventory and eight static rules, including bundled dependencies, ZIP, and uncompressed TAR |
| Static GitHub page | Initial browser interface for public GitHub inputs and selected local files | A separate, limited browser baseline; it is not a hosted scanning service |
| Cisco adapter | Explicit optional engine integration | Requires its own reviewed, pinned installation and documented analyzer configuration |
| NVIDIA integration | Planned evaluation | No initial detection or privacy claim relies on it |
| Full hosted service | Planned | No initial server, authenticated repository access, queue, or organizational policy service |

Code in this repository is the source of truth for delivered behavior. A roadmap item is not a released capability. Release notes must identify tested components and remaining gaps.

## Accepted inputs and command contract

The CLI accepts a local directory, file, supported archive, or public GitHub repository URL. Public URL inputs have the form `https://github.com/owner/repo` or a supported `tree` or `blob` URL under that repository. A GitHub `blob` URL retains an explicit single-file scope limitation. A local file scan covers that supplied file; a directory or archive is required to supply the wider bundle. The scanner does not accept arbitrary download URLs.

The initial Python archive reader supports ZIP and uncompressed TAR, including bounded nested archives of those formats. Gzip, compressed TAR, and other unsupported compressed formats remain inventoried with coverage gaps. Binary identity can be recorded, but binary semantics are outside the native baseline. Directory collection requires the secure platform primitives documented in the README; an unsupported platform must fail closed for directory inputs.

```text
python -m skill_sentry scan TARGET --format json|text
python -m skill_sentry scan TARGET --engine native|cisco
python -m skill_sentry scan TARGET --output PATH
python -m skill_sentry scan https://github.com/owner/repo --ref REF
```

`native` is the default engine. `--output` writes the report outside the target and refuses to replace an existing file. Rejected output locations must not receive a report. A GitHub ref must be resolved to an immutable commit before content acquisition. A mutable default branch is acceptable only as a request that is then resolved and recorded, not as the identity of the scanned content. For a named ref containing a slash, the CLI accepts a repository root URL with `--ref`; a full commit permalink is unambiguous in either interface.

## Functional requirements

| ID | Requirement | Acceptance evidence |
| --- | --- | --- |
| INPUT-1 | Read targets as data. Do not execute target commands, imports, hooks, or build tools. | A target containing execution lures and install hooks produces a report without invoking them. |
| INPUT-2 | Treat `.gitignore`, skill metadata, local configuration, and natural-language instructions as untrusted content. They cannot exclude files or change scanner policy. | A suspicious file under a target-ignored path is still inventoried and inspected. |
| INVENTORY-1 | Include hidden paths, `.git` contents, `node_modules`, `vendor`, and other bundled dependencies in the selected target. | Fixtures place the same indicator in each location and receive findings; no implicit Git metadata exclusion applies to local targets. |
| INVENTORY-2 | Account for discovered files and unsupported nonregular entries with a path, size when available, kind, inspection status, and any reason they were not inspected. Hash inspected original bytes where the contract provides a digest. | Inventory and summary counts reconcile, including unreadable and unsupported entries; traversal gaps disclose undiscovered scope. |
| INVENTORY-3 | Bound file count, bytes read, file size, traversal, archive expansion, and nested archive depth. Limits belong to the scanner and are included in the report. | Each exhausted budget produces a gap and an incomplete result. |
| ARCHIVE-1 | Inspect supported archive members without materializing target-controlled paths on the host filesystem. | Archive fixtures leave no extracted payload files outside scanner-managed memory or temporary state. |
| ARCHIVE-2 | Reject or explicitly mark unsafe archive names and entry types, including traversal, absolute paths, links, devices, duplicate canonical paths, and file/directory conflicts. | Adversarial archive fixtures produce gaps instead of silently choosing one interpretation. |
| ARCHIVE-3 | Apply cumulative expansion limits to nested archives and to actual bytes read, not only advertised member sizes. Unsupported or encrypted archives cannot yield a complete result. | Nested, oversized, malformed, and unsupported fixtures produce bounded incomplete reports. |
| SOURCE-1 | Accept only the documented public GitHub URL surface. Use fixed, reviewed GitHub API/download origins; never fetch a URL extracted from target content. | Non-GitHub, credential-bearing, malformed, and unsupported source URLs are rejected. |
| SOURCE-2 | Resolve and record an immutable commit before fetching the source tree and blobs. Do not fall back silently when a supplied ref cannot be resolved. | Reports identify requested source/ref and the resolved commit; resolution failure is incomplete. |
| SOURCE-3 | Report truncated tree responses, submodules, symlinks, missing blobs, request failures, and acquisition budgets. | These cases cannot become a clean complete result. |
| DETECT-1 | Match a documented, versioned native rule set against bounded available text. Preserve evidence location and remediation context. | Positive and benign controls cover each high-confidence rule and its expected false-positive boundaries. |
| DETECT-2 | Inspect bundled scripts and dependencies as well as instruction markdown. | A benign-looking `SKILL.md` with a suspicious bundled helper is not treated as instruction-only coverage. |
| REPORT-1 | Separate findings from coverage. Never emit an automatic `SAFE`, trusted, or verified-clean certification. | Text, JSON, and browser outputs use the documented qualified outcomes. |
| REPORT-2 | Keep output inert. Escape terminal control characters and render browser evidence as text. | Malicious filenames and snippets cannot run scripts, inject HTML, or forge terminal output. |
| PRIVACY-1 | Native local scanning does not upload target content or contact target-provided endpoints. Public GitHub acquisition is the documented network operation. | Network tests distinguish acquisition from scanning and prohibit content-triggered requests. |
| ENGINE-1 | Run optional engines only through an explicit choice and a reviewed pinned adapter. A missing, failed, timed-out, or incompatible engine yields a gap. | Adapter failure never becomes an empty successful result. |

The limits protect the scanner, but also constrain its conclusions. Reaching a limit is not evidence that the excluded content is benign.

## Report and decision contract

The initial JSON contract uses `schema_version: 1`. It records engine identity, `source`, `status`, `verdict`, `inventory`, `findings`, `gaps`, `summary`, and `limits`.

- `status` is `complete` or `incomplete`. Complete means the available text was inspected within the documented native baseline. It does not certify behavior, external dependencies, or remote payloads.
- `verdict` is `block`, `review`, or `no-baseline-findings`. `no-baseline-findings` describes the result of the baseline and must be shown with its coverage status.
- Each finding includes its rule, severity, category, affected path, available line and column, evidence excerpt, and remediation guidance.
- Each gap includes a code, affected path, and message. Binary or unsupported content is a gap, even when its identity can be recorded.
- Summary fields account for discovered, inspected, and uninspected files, inspected bytes, and findings.

| Exit code | Meaning |
| --- | --- |
| `0` | Complete baseline inspection with no findings |
| `1` | Findings or a review outcome with complete inspection |
| `2` | Incomplete inspection or an error, including when findings also exist |

Consumers must inspect both coverage and findings. An operational failure takes precedence over the finding exit code so CI cannot interpret a failed scan as a passed gate. Unknown schema versions must not be silently accepted by an integration.

## Static page requirements

The browser page accepts supported public GitHub URLs and identifies the resolved commit. It must apply its own file and byte limits, include hidden and bundled dependency paths in discovery, and expose omissions and GitHub API failures. It must not present itself as the CLI, Cisco integration, or a full hosted service.

The page reads public repository content directly from the GitHub API and verifies fetched blobs against the pinned object identity. It requires no access token and rejects redirects. It must not upload content to an unrelated scanning service, execute fetched code, follow links found in a skill, or insert target-controlled strings as HTML.

The browser uses the same eight-rule document with its own lower resource limits. It does not expand archives: archive, binary, and unsupported encoding entries produce gaps. Browser file or folder selections also retain an inventory gap because the File API cannot prove the supplied filesystem metadata or completeness. A selected repository subtree is labeled as that subtree, not the entire repository. Cancellation, worker failure, and timeout preserve an incomplete result and any already recorded findings.

The optional Cisco engine consumes a temporary snapshot made from the original bytes already acquired. Native semantic gaps, such as unsupported binary analysis, do not by themselves prevent that independent analysis. Missing or changed input, limits that prevent a complete snapshot, and acquisition failures do prevent it. An optional engine cannot erase native coverage gaps or turn an incomplete result into an installation approval.

## Updates, validation, and release gates

Upstream integrations are pinned to reviewed immutable revisions. Dependabot proposes dependency and GitHub Action updates weekly. The engine release watch produces a review summary and retained artifact; maintainers turn accepted engine changes into a pinned update PR. Neither mechanism merges or deploys updates automatically. Every update must include provenance and license review, a readable change summary, dependency changes, and regression results.

Required regression gates cover dependency-directory inclusion, prompt-injection inertness, archive path ambiguity, links and devices, expansion limits, unsupported content, GitHub URL restrictions, immutable acquisition, incomplete-result handling, and report rendering. Detection changes require positive fixtures and benign controls. Cross-engine or CLI/browser comparisons must state their respective scopes instead of claiming parity from a shared rule name.

No initial release claim should imply measured recall, absence of false negatives, or prevention of a future campaign without a documented evaluation.

## Background evidence

The design responds to the documented distinction between harmless-looking instructions and malicious bundled helpers in [JFrog's LeaderboardCoup research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/) and [SafeDep's independent repository analysis](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer). The requirements above are product commitments, not claims that the native baseline reproduces those vendors' analysis engines.
