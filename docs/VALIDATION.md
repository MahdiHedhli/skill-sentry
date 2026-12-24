# Initial validation

Date: December 22, 2026

## Verified locally

- 82 Python tests pass across core scanning, immutable acquisition, independent security regressions, the Cisco adapter contract, and upstream release monitoring.
- 27 Node tests pass for the browser scanner, mocked GitHub acquisition, coverage failures, cancellation, limits and text-only DOM rendering.
- Packaged Python wheel builds successfully. The packaged rule resource and CLI were exercised against the harmless fixture.
- Shared browser and Python rule packs match.
- GitHub Actions and Dependabot YAML files parse successfully.
- Static site builds with only web assets and reviewed rules.
- Workflow action commits were resolved from the official repositories on the review date.

Tests use inert content and harmless scanner stand-ins. A reported campaign marker in a fixture is not a functional malware sample.

## Not yet established

- Detection performance against real LeaderboardCoup or a representative benign/malicious corpus.
- Successful execution of the actual pinned Cisco distribution. The upstream-contract GitHub Actions job performs this check after publication.
- NVIDIA integration, which remains planned.
- Visual browser rendering and live browser CORS behavior. The cloud browser could not reach the workspace's local preview.
- A successful live CLI GitHub acquisition in this environment. One benign public-repository attempt returned an acquisition error, correctly reported as incomplete.
- Actual Windows integration. The standalone-file portability regression simulates unavailable directory descriptors.
- A complete transitive engine dependency lock or a production scanning sandbox.

## External validation status at initial review

Remote CI execution, scheduled maintenance activation, and Pages publication are not established by these local tests. Check the repository's current Actions runs and Pages deployment for those outcomes.
