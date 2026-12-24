# Upstream engines and update review

Skill Sentry uses a small local adapter instead of maintaining a fork of an entire upstream scanner. The native inspection remains independent. External engine results add evidence and explicit coverage gaps; they do not replace the acquired file inventory or certify that a skill is safe.

## Evaluated source pins

The machine-readable source of review metadata is [`upstreams.json`](../upstreams.json). These versions were reviewed on December 22, 2026.

| Upstream | Evaluated version | Source commit | Integration |
| --- | --- | --- | --- |
| [Cisco AI Defense Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner/releases/tag/2.3.4) | 2.3.4 | `737309ac2981a3e6a33f917273a65883b6da7041` | Optional local CLI adapter implemented |
| [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector/releases/tag/v2.14.0) | 2.14.0 | `507556b02a3025923859f9e6bc3b539d46ef8c4e` | Planned, no adapter invoked |

Both upstream repositories use Apache-2.0 licensing: [Cisco license at the evaluated commit](https://github.com/cisco-ai-defense/skill-scanner/blob/737309ac2981a3e6a33f917273a65883b6da7041/LICENSE) and [NVIDIA license at the evaluated commit](https://github.com/NVIDIA/SkillSpector/blob/507556b02a3025923859f9e6bc3b539d46ef8c4e/LICENSE). No upstream scanner source or malware samples are vendored in this project. A source commit identifies the reviewed repository state. It does not independently establish the provenance of a downloaded Python wheel or the installed executable.

## Optional Cisco adapter

The native scanner uses Python's standard library. Cisco is a separate optional dependency in [`requirements-engines.txt`](../requirements-engines.txt). Install it deliberately into a dedicated virtual environment, after reviewing dependencies, if you want the additional analysis:

```sh
python3 -m venv .venv-engines
.venv-engines/bin/python -m pip install -r requirements-engines.txt
PATH="$PWD/.venv-engines/bin:$PATH" python3 -m skill_sentry scan /path/to/skill --engine cisco --format json
```

The final command assumes Skill Sentry itself is installed, or that `PYTHONPATH=src` is set while working from this repository. The scanner never runs these installation commands automatically. `requirements-engines.txt` pins the direct Cisco package; its transitive dependencies are not a complete reproducible lockfile. A deployment requiring artifact-level reproducibility should create and review a platform-specific lock with package hashes in its build system.

The public Python entry point is:

```python
from skill_sentry.engines import run_cisco

result = run_cisco(
    snapshot_path,
    executable="/trusted/venv/bin/skill-scanner",  # Optional absolute path
    timeout_seconds=60.0,
    max_output_bytes=2_000_000,
    required=True,
    include_raw=False,
    use_behavioral=True,
    policy="strict",
    forbidden_roots=["/absolute/original/source"],
)
```

The caller must acquire a stable directory snapshot before calling the adapter. The CLI performs that acquisition separately and does not call Cisco when its acquired inventory has gaps. Pass the original source directory, or its parent for a file input, in `forbidden_roots`; entries must be absolute paths to existing directories and are resolved before use. The adapter rejects executables and PATH entries from both the snapshot and these original input roots, including symlink aliases, so a copied input cannot supply its own scanner or helper commands. It also removes relative PATH directories, creates a private working directory outside the snapshot, and constructs the subprocess environment from an allowlist. Credentials, proxy settings, Python import-path overrides, custom scanner configuration variables, and preload variables are not inherited. Its private HOME and configuration directories avoid the caller's normal per-user configuration.

There are only two possible subprocess operations, both using argument arrays with `shell=False`:

```text
/trusted/venv/bin/skill-scanner --version
/trusted/venv/bin/skill-scanner scan /absolute/snapshot --format json --compact --policy strict --use-behavioral
```

`policy` accepts only the upstream built-in `strict` or `balanced` preset. Turning `use_behavioral` off removes that one flag and its required analyzer. There are no arbitrary extra arguments, target-supplied policy files, custom rule packs, or install hooks. The adapter does not request LLM, VirusTotal, OSV, AI Defense, adjudication, upload, or other cloud analysis. It rejects a reported version other than 2.3.4 before invoking the scan. Version checks have a maximum ten-second timeout and 64 KiB combined output allowance, further limited by the caller's smaller budgets. Scan stdout and stderr share the configured output allowance. Timeouts and output overflow terminate the process group on POSIX; Windows termination applies to the direct process.

These controls are not an operating-system sandbox. They do not impose a memory quota or prevent a defective or malicious installed engine from using the network or accessing other files available to its OS user. Treat the installed engine and its dependencies as trusted code. Use a constrained container or equivalent OS isolation when that trust boundary needs stronger enforcement. Raw engine output is omitted by default because it can contain source snippets. Opting in retains a bounded local excerpt, never sends it anywhere, and can truncate the excerpt without changing the parsed findings.

### Result contract

Every engine result is a plain dictionary containing `name`, `version`, `expected_version`, `required`, `status`, `findings`, and `gaps`. Finding fields are `rule_id`, lowercase `severity`, `title`, `category`, `path`, `line`, `column`, `excerpt`, and `remediation`. Gap objects contain `code`, `message`, and optionally `path`.

| Status | Meaning |
| --- | --- |
| `ok` | The expected local profile produced valid JSON with no findings and no reported completeness failures |
| `findings` | The profile produced findings and no reported completeness failures |
| `incomplete` | Required evidence is missing, a limit was hit, the version differs, or the engine reports incomplete analysis |
| `failed` | Startup, subprocess exit, or report parsing failed |

`is_safe` from Cisco is not a completeness test. The adapter checks for all requested analyzers, `analyzers_failed`, valid finding counts, reported budget omissions, known coverage findings, and explicit incomplete metadata. An INFO severity omission still produces `incomplete`. A requested but missing engine is also `incomplete`, even if the caller marks it optional; `required` records caller intent without manufacturing a scan result. Known local analyzer names in 2.3.4 are `static_analyzer`, `bytecode`, `pipeline`, `correlation`, and optionally `behavioral_analyzer`. These names were checked in the [upstream analyzer implementations](https://github.com/cisco-ai-defense/skill-scanner/tree/737309ac2981a3e6a33f917273a65883b6da7041/skill_scanner/core/analyzers) and [scanner orchestration](https://github.com/cisco-ai-defense/skill-scanner/blob/737309ac2981a3e6a33f917273a65883b6da7041/skill_scanner/core/scanner.py).

Completeness here is a report-contract check. It does not prove that an upstream analyzer emits a coverage signal for every parser failure or supports every language construct. Cisco's JavaScript correlation analysis at this pin does not establish whole-program inter-module dataflow, so a benign instruction that imports a counterfeit bundled dependency requires the native inventory and import-chain inspection as additional evidence. Cisco's [loader](https://github.com/cisco-ai-defense/skill-scanner/blob/737309ac2981a3e6a33f917273a65883b6da7041/skill_scanner/core/loader.py) includes bundled dependency paths; this does not imply every bundled file receives every analyzer. NVIDIA is tracked for future use, but its context construction excludes directories such as `node_modules` at the evaluated pin. Its planned integration must account for such exclusions before it can contribute an acceptable coverage verdict. The `planned_engine("nvidia")` helper always returns `incomplete` with `ENGINE_NOT_IMPLEMENTED` and never invokes NVIDIA.

## Periodic upstream review

Run the metadata-only checker manually or from the scheduled repository workflow:

```sh
python3 scripts/check_upstreams.py \
  --manifest upstreams.json \
  --json artifacts/upstream-review.json \
  --markdown artifacts/upstream-review.md
```

The checker reads the latest stable release and resolves both the evaluated tag and the latest tag to commit SHAs using the official GitHub API. Comparing the evaluated tag again detects a tag that moved after review. The checker constructs official source links itself and does not trust arbitrary release links, download assets, execute release code, update the manifest, rebase, merge, or install anything. API response size and per-request time are bounded. Redirects are rejected. Lookups use no credentials by default. A CI job may explicitly opt into its scoped token with `--github-token-env GITHUB_TOKEN`; that token is sent only to `api.github.com`, never copied into reports. API failures produce an error state rather than an up-to-date result.

| Exit code | Meaning |
| --- | --- |
| `0` | The check completed; reports may still show an update requiring review |
| `1` | `--fail-on-update` was requested and a release, tag, or metadata change needs review |
| `2` | Manifest, API, or report-writing failure |

The Markdown report is suitable for a GitHub Actions job summary. The JSON report contains `review_required`, `errors`, and per-upstream `status` fields. A scheduled check is a review signal, not an update approval. The workflow should retain both reports as artifacts even if an API error occurs. Dependabot can separately propose weekly updates to the direct package pin, but such a PR intentionally fails the pin consistency test until review updates the manifest and adapter expectations too.

### Updating an evaluated pin

1. Read the official release notes and diff from the recorded commit. Review dependency and license changes, CLI arguments, report schema, analyzer names, omitted-file behavior, new network or execution capabilities, and reported security fixes.
2. Confirm the new tag's full commit SHA. Inspect new default behavior before allowing the adapter to accept the version. Preserve the local-only profile and explicit incomplete states.
3. Update the corresponding entry in `upstreams.json`. For Cisco, update `requirements-engines.txt`, `CISCO_PINNED_VERSION`, and `CISCO_PINNED_COMMIT` in `engines.py` in the same reviewed change. NVIDIA remains `planned` until a real, tested adapter exists; updating its tracking pin alone does not implement it.
4. Update contract fixtures as needed and run the engine and upstream tests. For a release candidate, also test the real pinned engine in an isolated environment against an inert skill corpus and record its JSON/analyzer behavior. Unit tests in this repository use harmless local executable stubs, so passing them alone does not prove interoperability with a newly installed release.
5. Review and merge the complete change through normal repository review. No process in this project automatically approves or merges an upstream update.

## Validation performed in this project

The adapter tests exercise its fixed argument vector, clean environment and working directory, target-local executable rejection, bounded version check, time and output limits, malformed JSON handling, version mismatch, analyzer omission/failure handling, and finding normalization. The checker tests cover update detection, moved tags, malformed metadata, API errors, official-host-only requests, blocked redirects, output generation, and agreement among the manifest, direct package pin, and adapter constants. They do not install or execute Cisco, NVIDIA, or any supplied skill. Live upstream source metadata was inspected separately when selecting the recorded pins.
