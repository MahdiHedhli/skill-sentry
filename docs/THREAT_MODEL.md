# Skill Sentry threat model

**Scope:** native baseline, public GitHub acquisition, static browser interface, and optional analyzer boundary
**Last updated:** 2026-12-22

## Security objective

Skill Sentry must let a defender inspect an untrusted skill without handing that skill an execution opportunity. It should identify evidence that merits investigation and make incomplete coverage difficult to mistake for a favorable verdict.

The scanner is a security tool that consumes attacker-controlled input. The input is not trusted merely because it came from GitHub, was returned by a package manager, passed another scanner, or appears in a popular directory. A commit identifier establishes which content was requested. It does not establish the content's trustworthiness.

## Assets and assumptions

The protected assets are the operator's files and credentials, the host's execution environment, internal network services, CPU/memory/storage budgets, and the integrity of the report. The browser interface additionally protects the user's browser context and the accuracy of the information it displays.

The operator chooses the target and any optional analyzer. The operating system, Python runtime, browser, installed scanner dependencies, and approved GitHub service endpoints are assumed trustworthy for the initial model. Their compromise is a separate risk. A target can control its bytes, paths, archives, metadata, instructions, source links, and repository history. It can also change a mutable branch while a scan is running.

A scan of an already compromised machine cannot establish the integrity of the operating system or the evidence it returns. Skill Sentry is not an endpoint recovery tool.

## Trust boundaries

| Boundary | Untrusted input | Required treatment |
| --- | --- | --- |
| Operator to source acquisition | Repository URL, ref, selected subpath | Parse against the supported GitHub surface; resolve an immutable commit; apply fixed request policy |
| Filesystem to collector | Files, hidden directories, links, changing files, special entries | Read as bounded data; do not follow links outside the authorized scope or open devices |
| Archive to member reader | Member names, types, sizes, compression, nesting, metadata | Validate canonical paths and types before bounded reading; do not extract to target-controlled paths |
| Collector to detector | Instructions, scripts, configs, dependencies, evidence text | Data only; no imports, setup, execution, or obedience to natural-language instructions |
| Detector to report | Finding locations, filenames, excerpts, errors | Structured serialization, inert text rendering, and explicit coverage gaps |
| Native engine to optional engine | Collected target content and engine invocation | Explicit selection, pinned implementation, documented data flow, bounded process lifetime |
| Maintainer to release | Upstream changes, dependencies, rules, workflows | Reviewed PRs, immutable pins, regression tests, and recorded provenance |

## Principal abuse cases

### 1. Instructions that turn inspection into execution

A skill can tell the reviewer or agent to run a setup check, import a helper, repair a broken configuration, or fetch another file before proceeding. Repository rule files can carry the same lure.

**Control:** treat all target instructions as inert text. Do not source shell files, import Python/JavaScript, run package managers, install dependencies, invoke target CLIs for `--version`, or execute a target-supplied diagnostic. The target cannot alter the scanner's policy or exclude files.

**Residual risk:** a human or separate agent may later follow the instructions. A scan report must not authorize that action automatically.

### 2. A benign instruction file with a malicious dependency

A top-level skill can appear ordinary while a bundled package, hidden file, or vendored dependency contains the payload. An impostor may claim the same name and version as a legitimate registry package.

**Control:** inventory hidden paths and bundled dependencies, including `.git` contents, `node_modules`, and `vendor`. Target ignore files cannot remove them from scope. Inspect available text throughout the selected bundle. A reputation result for a package name cannot substitute for examining the bytes actually supplied.

**Residual risk:** pattern matching does not prove semantic safety. Obfuscation, novel behavior, external downloads, and unsupported formats can exceed the baseline.

### 3. Archive paths that escape or admit two interpretations

An archive can contain `..`, absolute paths, alternate separators, symbolic or hard links, device entries, duplicate names, or paths that conflict after normalization. A directory and a file may compete for the same canonical path. Different platforms or archive readers may interpret these inputs differently.

**Control:** inspect members without filesystem extraction. Validate the complete normalized member path, reject unsafe entry types, and detect duplicates and file/directory conflicts. Never silently select a last-wins member. Reject or report path interpretations that the scanner cannot represent safely.

The initial Python reader supports ZIP and uncompressed TAR. Directory entries count toward archive entry limits, and the path ledger checks file/directory conflicts and case-folded or Unicode-normalized collisions. Compressed TAR and other unsupported formats produce gaps. The browser does not expand archives and reports that missing coverage explicitly.

**Residual risk:** an archive parser can have implementation defects. Keep dependencies reviewed and test malformed metadata, path encodings, and platform-specific path forms. Unsupported archive semantics are gaps, not accepted evidence of safety.

### 4. Resource exhaustion

Large trees, huge text files, compression bombs, deeply nested archives, extremely long paths, and excessive findings can exhaust memory or make a review unresponsive.

**Control:** apply scanner-owned budgets to traversal, member count, actual expanded bytes, file size, nested depth, and evidence output. Stop work when a bound is reached and mark the affected scope incomplete. Enforce limits while reading; advertised archive sizes alone are insufficient.

**Residual risk:** any resource bound sacrifices coverage. The report must say what was omitted. A budget failure cannot be collapsed into zero findings.

### 5. Source acquisition reaches an unintended network destination

A URL can disguise its host, include credentials, exploit parsing differences, redirect to an arbitrary endpoint, or name an internal service. Target content can also embed URLs that entice a scanner to fetch follow-on payloads.

**Control:** the initial URL surface is public GitHub only. Construct API/download requests from validated repository and ref components. Permit only reviewed GitHub origins and validate or reject redirects. Never fetch URLs merely because they appear in a skill. Do not attach operator secrets to source acquisition.

**Residual risk:** the static page makes browser requests, not server-side fetches, but must still enforce its source policy. GitHub-only acquisition does not mean repositories are trustworthy. A future hosted fetcher requires its own SSRF, DNS, redirect, credential, and tenant-isolation review.

### 6. The scanned revision differs from the installed revision

A repository may be clean at discovery and malicious minutes later. Separate branch-relative requests can observe different revisions during one scan. A reviewer may also install a different source that shares the same skill name.

**Control:** resolve a ref to a commit before fetching content, use that immutable identity for subsequent requests, and record the source and resolved revision. Record file digests when available. Do not silently fall back to a default branch on failure.

**Residual risk:** a scan does not control a later installation. Consumers must compare the exact source and revision they will use. Local files can change during collection; observed read failures or inconsistencies require gaps, and a local scan is not an atomic snapshot guarantee.

### 7. Incomplete coverage appears clean

An attacker can hide relevant content in binaries, unsupported archives, unreadable paths, submodules, symlinks, or content beyond a scan limit. A remote API may also return a truncated tree or fail partway through acquisition.

**Control:** maintain an inventory and a separate gap list. Expose `complete` or `incomplete` independently from findings. An incomplete scan exits with code `2`, even if it also has serious findings. Use `no-baseline-findings` only as a qualified baseline outcome and never as a safety certification.

**Residual risk:** previously executed malware may have rewritten its source. A clean present-day scan does not rule out historical execution or data theft.

The browser always marks local file and folder selections incomplete because its File API cannot establish a complete filesystem inventory. A public GitHub subtree can complete within its declared scope; files elsewhere in the repository remain outside that scope. A selected single repository file, a truncated API tree, cancellation, and a failed worker cannot yield a complete baseline result.

### 8. Evidence attacks the report viewer

Filenames, snippets, and errors can contain HTML, script syntax, terminal escape sequences, misleading line breaks, or deceptive Unicode. Archive contents can include active SVG or HTML files.

**Control:** render source evidence as text, serialize JSON with a real encoder, escape terminal controls, and do not preview target assets as active browser content. Keep original bytes separate from display-normalized evidence when needed for investigation.

**Residual risk:** visual deception remains possible. Show precise paths and rule identifiers, and avoid interpreting a filename as an instruction or URL to open.

### 9. A scanner dependency or update becomes the attack path

An upstream analyzer, rule update, package dependency, or CI workflow can change what executes and where content is sent. An apparently small version update may alter exclusions or turn on a hosted analyzer.

**Control:** pin upstream revisions and review updates through PRs. Record license and data-flow changes. Run regression tests for inventory coverage, inert inspection, archive bounds, report semantics, and benign controls. Weekly automation proposes updates; it does not merge or publish them.

**Residual risk:** a pin is a content identity, not a guarantee. Scanner dependencies and upstream analyzers require continued review.

## Optional engines and data handling

The native local baseline reads the selected target and writes its report. It does not upload target content. Public GitHub acquisition is a separate, documented network activity.

The Cisco adapter is optional and must not install or silently update its analyzer while examining a target. It consumes a temporary snapshot of the initial bytes retained by collection, rather than rereading a potentially changed target. It may analyze a complete snapshot even when the native text detector reports semantic gaps. Acquisition gaps prevent invocation, and the external engine cannot erase a native gap.

Its selected analyzers, revision, configuration, and coverage belong in the report. Missing prerequisites, errors, timeouts, incompatible output, and incomplete external analysis must remain visible. The process controls are not an operating-system sandbox. Any hosted or model-backed analyzer requires a separately documented content-transfer decision.

NVIDIA integration and a full hosted service are planned work. This threat model does not claim that their execution, privacy, or isolation controls already exist.

## Initial assurance and explicit exclusions

The native baseline can provide deterministic inventory and evidence from supported text within its bounds. It does not provide dynamic malware execution, arbitrary deobfuscation, general binary analysis, remote-payload analysis, package-registry integrity proofs, complete prompt-injection detection, or endpoint incident response.

The release review must verify the controls against the actual implementation. Required negative tests include attempts to exclude vendored files, execute setup lures, traverse archive paths, use links or devices, collide member names, exhaust budgets, escape the GitHub URL surface, inject report HTML or terminal controls, and convert operational errors into successful results. Tests use inert fixtures; they do not require running malware.

## Research context

[JFrog](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/), [SafeDep](https://safedep.io/blog/malicious-agent-skills-skills-sh-infostealer), and [Corgea](https://corgea.com/research/leaderboardcoup-skills-sh-fake-agent-skills-windows-infostealer-december-2026) document instruction-driven execution, malicious bundled helpers, changing source content, and limits of a clean post-execution search. Those observations motivate the controls; they do not establish the effectiveness of this implementation before testing.
