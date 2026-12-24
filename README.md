# Skill Sentry

**Inspect the bundle. Account for the gaps. Keep the agent out of trouble.**

[Open the browser scanner](https://mahdihedhli.github.io/skill-sentry/) · [Validation record](docs/VALIDATION.md) · [Roadmap](docs/ROADMAP.md)

Skill Sentry inventories and scans agent skill bundles, including bundled dependencies, hidden files and nested packages. It gives each result an explicit coverage status and keeps upstream detection engines behind versioned adapters.

This is an initial alpha implementation. Its small native rule set is a transparent baseline, not a complete malware detector or a safety certificate. No live LeaderboardCoup sample has been tested.

## What is implemented

- Python CLI with no mandatory third-party runtime dependency.
- Local directory and file scanning, including node_modules, vendor, hidden paths and Git metadata. Target-owned ignore files do not change scope.
- Bounded ZIP and uncompressed TAR inspection without extraction or target execution.
- Public GitHub URL acquisition pinned to an immutable commit, with Git object identity checks.
- File inventory, SHA-256 digests, findings, explicit coverage gaps and JSON reports.
- Optional local adapter for Cisco AI Defense Skill Scanner 2.3.4.
- GitHub Pages frontend for browser-only baseline scans of public GitHub URLs and selected local files.
- Regression tests, pinned GitHub Actions, weekly Dependabot PRs and an upstream release watch.

NVIDIA SkillSpector 2.14.0 is tracked for evaluation. Its adapter is not implemented. A hosted full-engine scanning service is a later milestone.

## Run locally

Python 3.11 or newer is required. On macOS and Linux the CLI uses secure descriptor-based directory traversal. On platforms without it, scan an archive or a public GitHub URL.

~~~sh
python -m pip install .
skill-sentry scan ./my-skill --format json
skill-sentry scan ./bundle.zip --format json --output ../bundle-report.json
skill-sentry scan https://github.com/OWNER/REPOSITORY/tree/main/skills/example --format json
~~~

For a branch name containing a slash, use the repository root URL and an explicit revision:

~~~sh
skill-sentry scan https://github.com/OWNER/REPOSITORY --ref feature/review --format json
~~~

Results are written outside the input, and an existing report is never silently overwritten. Reports can contain sensitive paths and evidence excerpts.

### Optional Cisco engine

Install the pinned trusted scanner distribution separately. Skill Sentry does not install software while scanning a target.

~~~sh
python -m pip install -r requirements-engines.txt
skill-sentry scan ./my-skill --engine cisco --format json
~~~

The adapter checks the installed version, uses a fixed argument list, removes inherited credentials from the subprocess environment, bounds execution/output, and verifies the expected analyzers. It runs on a temporary snapshot of the bytes already acquired. No LLM or cloud analyzer is enabled by default.

These controls are not an operating-system sandbox. Use an unprivileged disposable environment for hostile inputs. Actual Cisco integration is checked by the upstream-contract CI job; local adapter tests use controlled stand-ins.

## Understand the result

| Field | Meaning |
| --- | --- |
| status: complete | The stated baseline inspection completed within its supported scope. |
| status: incomplete | At least one input or required analysis could not be completed. |
| verdict: block | A HIGH or CRITICAL finding meets the initial blocking policy. |
| verdict: review | Findings or coverage gaps require review. |
| verdict: no-baseline-findings | No baseline pattern matched in a completed inspection. This does not mean safe. |

Exit codes are 0 for complete/no findings, 1 for findings, and 2 for incomplete inspection or an operational error. A blocking finding can coexist with incomplete coverage and exit 2. Consumers must inspect both status and findings.

Binary semantics, unsupported compressed formats, symlinks, unavailable submodules, LFS pointers, budget limits and failed acquisition produce gaps. External runtime downloads and unbundled transitive dependencies are not fetched.

## Browser and GitHub Pages

The site runs its native baseline in a Web Worker. It uses no external CDN, accepts no tokens, and does not send local file contents to a hosted scanner. Public URL scans contact GitHub directly.

GitHub Pages is static hosting. It cannot run the Python Cisco engine. The web interface labels its baseline scope and exposes missing coverage rather than pretending the two modes are equivalent.

Supported URLs are public github.com repository, tree and blob links. Use the source repository URL from a skills.sh listing. Arbitrary websites and private GitHub repositories are not supported by the public frontend.

Unauthenticated GitHub request limits can interrupt larger scans. All inaccessible files remain uninspected in the report. A narrower skill subfolder URL or local CLI scan is the practical alternative.

### Preview

~~~sh
python scripts/sync_rules.py
python -m http.server --bind 127.0.0.1 8765
~~~

Open http://127.0.0.1:8765/web/ in your browser.

### Publish the optional site

1. Push this project to its GitHub repository.
2. Configure Settings > Pages > Source as GitHub Actions.
3. Run the Publish scanner site workflow from the main branch.

Publication is manual. The workflow tests the project and publishes only the web assets and baseline rules. It does not publish scan reports, local snapshots, credentials or source archives.

## Keep upstream improvements

Skill Sentry integrates engines through small adapters instead of maintaining a large copy of their source.

- Cisco and NVIDIA evaluation pins, exact commits and integration status live in upstreams.json.
- Dependabot proposes Python and GitHub Action updates weekly.
- The Monday upstream watch reports new official engine releases as a workflow summary and retained artifact.
- Dependency changes require synchronized, reviewed engine pins and passing contract/security tests.
- Updates never auto-merge or silently change the installed detector.

See [upstream maintenance](docs/UPSTREAMS.md) for the exact review procedure.

## Verify

~~~sh
python scripts/test.py
python scripts/sync_rules.py --check
node --test tests/test_web*.mjs
python scripts/build_site.py
~~~

Tests use inert fixtures. The suspicious fixture contains a reported marker in a bundled dependency; it contains no functional payload.

## Project documents

- [Requirements and acceptance criteria](docs/REQUIREMENTS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Roadmap](docs/ROADMAP.md)
- [Upstream maintenance](docs/UPSTREAMS.md)
- [Security reporting and limitations](SECURITY.md)

## Background and references

The project grew from the LeaderboardCoup investigation. Its focus is complete bundle inventory, explicit analysis coverage and review of the actual bytes installed. It makes no claim that skills.sh infrastructure was compromised.

- [JFrog incident research](https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/)
- [Cisco AI Defense Skill Scanner](https://github.com/cisco-ai-defense/skill-scanner)
- [NVIDIA SkillSpector](https://github.com/NVIDIA/SkillSpector)
- [GitHub Pages hosting model](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages)
- [GitHub REST CORS support](https://docs.github.com/en/rest/using-the-rest-api/using-cors-and-jsonp-to-make-cross-origin-requests)

Apache-2.0. Upstream projects retain their own licenses and attribution.
