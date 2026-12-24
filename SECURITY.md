# Security

Skill Sentry processes untrusted files as data. It does not intentionally run skill instructions, package installers, lifecycle hooks, or bundled code.

Please report a security defect privately through GitHub private vulnerability reporting when enabled. Do not attach credentials, live malware, customer content, or private scan reports to public issues.

## Current boundaries

- The baseline is a small deterministic rule set, not a complete malware detector.
- Local and URL input include bundled dependency directories and hidden paths.
- Symlinks, missing objects, unsupported encodings, binaries and unsupported compressed formats are recorded as gaps.
- The browser is a baseline preview. Cisco runs separately through the local adapter.
- Reports can include sensitive excerpts and paths. Keep private reports private.
- Run the CLI under a dedicated unprivileged account or disposable container when inspecting untrusted input. Static file parsers are still attack surfaces.
- An upstream analyzer runs as trusted scanner code. The adapter's process and environment controls are not a complete operating-system sandbox.
- The initial requirements file pins the top-level Cisco distribution, not all transitive packages. A fully locked, hash-verified engine environment is required before production enforcement.
- A completed scan does not establish that prior execution did not occur or that a skill is safe.

The complete boundary and acceptance criteria are in docs/THREAT_MODEL.md and docs/REQUIREMENTS.md.
