# Contributing to AzProwl

Thanks for the interest. AzProwl is a single Go binary plus an embedded
HTML/CSS/JS frontend served from `internal/server/ui/`. Most contributions
fall into one of three buckets: new recon modules (Go), new UI surfaces
(JS/HTML/CSS), or doc / reference fixes (Markdown).

## Quickstart for contributors

```bash
git clone https://github.com/0xDanje/azprowl.git
cd azprowl
go build -o azprowl ./cmd/azprowl
./azprowl                  # opens http://127.0.0.1:8080
./azprowl -no-open         # don't auto-open the browser
```

On Windows, replace `./azprowl` with `.\azprowl.exe`.

## Repo layout

- `cmd/azprowl/` — CLI entry point.
- `internal/auth/` — token minting, FOCI exchange, cert auth, JWT
  parsing.
- `internal/store/` — bbolt-backed token store at `~/.azprowl.db`.
- `internal/arm/`, `internal/graph/` — ARM and Microsoft Graph clients.
- `internal/entra/`, `internal/kv/`, `internal/storage/`,
  `internal/logicapps/`, `internal/enum/` — per-feature recon
  implementations. Each exports a `Config` + `Run` (or similar) that
  streams SSE log lines and writes a structured result.
- `internal/server/` — HTTP handlers + SSE plumbing. `ui/` holds the
  embedded frontend (one large `app.js`, `index.html`, `styles.css`).
- `internal/sse/` — shared SSE log helpers (`Banner`, `Info`, `OK`,
  `Fail`).
- `internal/output/` — file output helpers (loot/*).
- `docs/style-contract.md` — UI style contract.

The frontend `app.js` is large (~6700 lines). It is organised into
labelled `/* ═══ SECTION ═══ */` banners — search for the banner that
matches the feature you're touching rather than scrolling.

## Style

- Go code: `gofmt -w` and `go vet ./...` before pushing. CI will reject
  non-formatted files.
- Comments: explain *why*, not *what*. Don't reference the current task,
  fix, or callers ("used by X", "added for Y flow") — those belong in the
  PR description.
- Avoid backwards-compatibility shims (hidden no-op buttons, renamed
  unused vars, `// removed` placeholders). If something is unused,
  delete it.
- Per-feature recon modules: stream human-readable progress through
  `sse.Info` / `sse.OK` / `sse.Fail`, and write structured result data
  through whatever `Result` type the package exposes.

## Commits

Short subject line, explanation under it. Example shape:

```
Storage: inline table + severity buckets; drop log-only render

The Storage page was log-output-only. Operator had to tail the log box
to see what was happening; no in-UI table of accounts/containers.

Renders inline now per the style contract: ...
```

Co-author trailer is optional.

## Pull requests

- One topic per PR. Mixing a refactor with a feature makes review hard.
- Include a manual test plan if the change is observable in the UI
  (which step you clicked, what you expected to see, what actually
  happened).
- Link related issues / advisories where relevant.

## Filing issues

Use the issue templates. For potential vulnerabilities, follow
[SECURITY.md](SECURITY.md) instead of filing a public issue.
