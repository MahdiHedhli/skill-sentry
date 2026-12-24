# Validation record

Initial local review: December 22, 2026. Hosted and browser validation: December 23, 2026, America/New_York.

## Verified locally

- 82 Python tests pass across core scanning, immutable acquisition, independent security regressions, the Cisco adapter contract, and upstream release monitoring.
- 27 Node tests pass for the browser scanner, mocked GitHub acquisition, coverage failures, cancellation, limits and text-only DOM rendering.
- Packaged Python wheel builds successfully. The packaged rule resource and CLI were exercised against the harmless fixture.
- Shared browser and Python rule packs match.
- GitHub Actions and Dependabot YAML files parse successfully.
- Static site builds with only web assets and reviewed rules.
- Workflow action commits were resolved from the official repositories on the review date.

Tests use inert content and harmless scanner stand-ins. A reported campaign marker in a fixture is not a functional malware sample.

## Verified on GitHub and the public site

Tested source commit: [`0371df57298ab63d9e3c8976bcdf6903de59c18f`](https://github.com/MahdiHedhli/skill-sentry/commit/0371df57298ab63d9e3c8976bcdf6903de59c18f). Its Git tree matches the verified 50-file source package exactly.

- [Verification run 51481184166](https://github.com/MahdiHedhli/skill-sentry/actions/runs/51481184166) passed all five jobs. The 82 Python tests, 27 Node tests, shared-rule check and site build passed under each Python version from 3.11 through 3.14.
- The [real Cisco integration job](https://github.com/MahdiHedhli/skill-sentry/actions/runs/51481184166/job/159093872400) installed `cisco-ai-skill-scanner==2.3.4` and completed the inert smoke using the strict policy and behavioral analysis. The normalized result had one informational `MANIFEST_MISSING_LICENSE` finding and zero gaps. The fixture has no license frontmatter. The contract passed because analysis completed; it did not return zero findings.
- [Pages deployment 51481457294](https://github.com/MahdiHedhli/skill-sentry/actions/runs/51481457294) passed and published [the browser scanner](https://mahdihedhli.github.io/skill-sentry/). The root redirect and desktop Chrome layout were observed.
- A live browser scan of the [inert suspicious fixture at the tested commit](https://github.com/MahdiHedhli/skill-sentry/tree/0371df57298ab63d9e3c8976bcdf6903de59c18f/fixtures/suspicious) inspected 2 of 2 files, returned one HIGH `SS006` finding in `node_modules/example-marker/index.txt`, and reported zero coverage gaps. The displayed pinned commit matched the requested revision. This exercised the published page, Web Worker, direct GitHub CORS requests, acquisition, shared rules and report rendering together.
- [Upstream watch 51481579480](https://github.com/MahdiHedhli/skill-sentry/actions/runs/51481579480) passed. Its [retained report](https://github.com/MahdiHedhli/skill-sentry/actions/runs/51481579480/artifacts/17725017777), checked December 23 at 8:21 p.m. Eastern, reported `review_required=false` and `errors=false`.

| Upstream | Evaluated and latest tag | Evaluated, current-tag and latest commit | Result |
| --- | --- | --- | --- |
| Cisco AI Defense Skill Scanner | `2.3.4` | `737309ac2981a3e6a33f917273a65883b6da7041` | Up to date |
| NVIDIA SkillSpector | `v2.14.0` | `507556b02a3025923859f9e6bc3b539d46ef8c4e` | Up to date; integration remains planned |

These are functional integration results. They do not establish detection effectiveness against real malware. Weekly maintenance is configured on the default branch; the initial watcher execution was a manual dispatch. Upstream updates do not auto-merge.

## Not yet established

- Detection performance against real LeaderboardCoup or a representative benign/malicious corpus.
- NVIDIA integration, which remains planned.
- Browser coverage beyond the observed desktop Chrome run, including mobile file pickers.
- A successful live CLI GitHub acquisition in this environment. One benign public-repository attempt returned an acquisition error, correctly reported as incomplete.
- Actual Windows integration. The standalone-file portability regression simulates unavailable directory descriptors.
- A complete transitive engine dependency lock or a production scanning sandbox.

## Historical boundary

The December 22 local review alone did not establish hosted CI, actual Cisco execution or live browser behavior. The December 23 results above close those specific gaps for the stated revision and fixtures. Check the repository's current Actions runs and deployed revision when evaluating later changes.
