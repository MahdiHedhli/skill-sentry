# Skill Sentry browser preview

This directory is a dependency-free static frontend. It runs the shared native
baseline from `../rules/baseline.json` in a module Web Worker. It does not load or
claim to run Cisco Skill Scanner or NVIDIA SkillSpector.

## Run and deploy

Serve the repository root with a static HTTP server, then open `/web/`:

```sh
python -m http.server 8000
```

Use `http://localhost:8000/web/` for local development. Opening `index.html` as a
`file:` URL does not provide the module-worker and fetch environment this app
needs. Production should use HTTPS.

The site output must preserve both `/web/` and `/rules/`. The worker reads
`../rules/baseline.json`; do not deploy the `web` directory alone. The repository's
site build script copies the public site inputs. There is no runtime build step,
package installation, external font, analytics script, or CDN dependency.

## Source handling

| Input | Behavior |
| --- | --- |
| Public GitHub repository URL | Resolve its default branch to a commit, then inventory the pinned repository tree. |
| GitHub `/tree/` URL | Resolve the longest supported ref prefix and pin it to a commit, then inventory the selected subtree. |
| GitHub `/blob/` URL | Inspect the selected pinned file and retain a gap because the complete skill payload was not supplied. |
| Local folder | Inspect the browser-supplied files locally and retain a filesystem-inventory gap. |
| Local files | Inspect selected files locally and retain a partial-selection gap. |

Only HTTPS `github.com` URLs without credentials, queries, or fragments are
accepted. Target URLs are never fetched as arbitrary network destinations.
GitHub requests go directly to `api.github.com`, without credentials or tokens;
redirects are rejected. No target code or package is installed or executed.

Branches containing slashes are resolved by testing bounded ref prefixes, longest
first. Deep ambiguous URLs must use a full commit permalink. Once resolved, every
tree and blob request uses object IDs. Blob size and object digest are verified
before text inspection. Git's object hash is used only to check correspondence
with the selected snapshot; this does not establish publisher trust.

Inventory does not honor target ignore files or exclude hidden, `vendor`, or
`node_modules` paths. Recursive-tree truncation is explicit. A bounded walk of
non-recursive subtrees attempts to recover more inventory, while the result stays
incomplete. Symlinks and submodules are recorded and not followed. Unsupported
binary data, archives, encodings, and Git LFS pointers remain uninspected entries.
The preview does not fetch external dependencies or runtime downloads.

The browser File API does not prove that a folder picker included symlinks,
submodules, hidden entries, or every filesystem object. Local previews therefore
retain that gap even when all supplied text was inspected. Use the local scanner
for a filesystem inventory with its supported metadata checks.

## Bounds and outcomes

Defaults are exported in every report: 500 files, 1 MiB per file, 20 MiB content,
50 GitHub requests, 8 MiB per API response, 40 MiB transfer, 500 findings, 100
findings per file, 12 ambiguous ref candidates, 64 levels in subtree recovery,
20 seconds per GitHub request, and two minutes for the browser scan.

Acquisition and analysis run in a worker. Cancellation aborts requests, and the UI
can terminate a worker that is busy in a regular expression. A main-thread
watchdog also terminates the worker at the overall time limit. The latest received
inventory survives termination. Pending files retain uninspected status.

Final status is `complete` or `incomplete`. Cancellation adds `cancelled: true`
and a gap. The browser emits these verdicts:

| Verdict | Meaning |
| --- | --- |
| `block` | A high or critical baseline finding requires review before installation. This does not assert confirmed compromise. |
| `review` | Other findings, incomplete coverage, a failure, or cancellation requires review. |
| `no-baseline-findings` | Discovery and native text inspection completed for the declared scope, with no recorded findings or gaps. This is not an installation approval. |

Source text is rendered with `textContent`, never as HTML or Markdown. Controls
and bidirectional override characters are made visible. Finding links are
constructed from the validated repository, commit, and path. Exported JSON stays
local, but can include source excerpts and should be reviewed before sharing.
No report or scan history is persisted by this app.

## Validation

```sh
node --test tests/test_web*.mjs
```

Tests use inert text and mocked GitHub REST responses. They cover source
validation, immutable pinning and blob verification, hidden and dependency paths,
resource limits, incomplete acquisition, cancellation, and injection-safe DOM
construction. They are not evidence of real-malware detection or a full browser
compatibility certification.

Primary API references:

- [GitHub tree objects and truncation](https://docs.github.com/en/rest/git/trees)
- [GitHub blob objects and response encodings](https://docs.github.com/en/rest/git/blobs)
- [GitHub unauthenticated rate limits](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
