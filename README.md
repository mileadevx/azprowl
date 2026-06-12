# AzProwl

<p align="center">
  <img src="internal/server/ui/logo.png" alt="AzProwl — Azure Red Team Tool" width="380">
</p>

<p align="center">
  <strong>All-in-one Azure red team reconnaissance platform.</strong><br>
  Single Go binary, no PowerShell / Az module / C compiler.
</p>

---

## What it does

Trades an OAuth refresh token (or a stolen PFX cert) for scoped access tokens against ARM, Microsoft Graph, Key Vault, and Storage data-planes — then enumerates and extracts from Azure and Microsoft 365 environments.

### Highlights

- **Web UI** — dark blue/cyan single-page app, run `azprowl.exe` with no flags to open `http://127.0.0.1:8080`
- **Persistent token store** — bbolt-backed at `~/.azprowl.db`. Refresh tokens, derived access tokens, and per-token labels survive restarts
- **Token mint pipeline** — every child token a recon job mints (ARM → KV, ARM → Storage, etc.) is auto-saved with a descriptive label and toasted on the UI
- **Inline references** — Resources page in the sidebar ships short per-function docs for every feature area

---

## Features

### Tokens and Auth

- **Device Code Phishing** — drive an OAuth device-code flow against any first-party FOCI client (Azure CLI, Teams, Office, Graph PowerShell, etc.); refresh token lands in the stored list automatically when the target completes auth
- **Cert Auth (PFX)** — OAuth client-credentials flow with a signed JWT assertion. Authenticate as an app registration from a stolen PFX; result token auto-saves
- **Ready-to-paste snippets** — Cert Auth also emits `Connect-MgGraph`, `Connect-AzAccount`, and raw REST equivalents for the same credentials
- **FOCI Exchange** — trade a stored token for another client id's token (same user identity, different consented scopes / app quota tier)

### Entra ID

**Enumerate All** button fires every tab in parallel:

- Users, Service Principals, Groups, Directory Roles, Devices, Applications
- Conditional Access, Admin Units, Group Owners, OAuth2 Grants, External Apps
- Shadow Admins, Tenant Policy
- **Most Interesting** — cross-section rollup of critical + high severity findings from every Post-Auth tab, sorted by severity bucket

### Compute

- Walks every subscription
- Lists every ARM resource the principal can read
- Classifies effective permissions per resource into **critical / high / medium / low** buckets
- Click any row to see the full bucketed permission list

### Key Vault

- **ARM phase** — lists vaults across all subscriptions + per-vault RBAC summary
- **Data-plane phase** — enumerates every secret + cert, dumps values
- **Cert exports** — PFX (with private key) + PEM + raw base64 written to the configured output directory

### Storage

- Unified Findings + Explorer view
- Storage accounts table is the entry point
- **Browse** opens the Storage Explorer cards below (containers → virtual folders → blobs → text-blob preview)
- Sensitive-data scan runs on every previewed blob

### Logic Apps

- Lists every Logic App across subscriptions
- Per-app drill exposes trigger config + lazy-loaded run history
- Per-action input/output inspection with sensitive-data scanning (API keys, passwords, bearer tokens, connection strings, tenant ids, app ids, usernames)

### OneDrive

- Lists files the active token can read from the signed-in user's drive
- Inline preview + download

### Resources

- Inline reference docs covering every feature
- Severity model + output-path semantics
- Lives in the Meta nav group

### Dev Log

- Captures every fetch round-trip + nav event + JS error
- Ring-buffered to 500 entries
- Filter by category, pause on demand
- The first place to look when a recon page misbehaves

### Headless CLI

- Pass `-refresh-token`, `-client-id`, and `-tenant-id` to run Key Vault recon to stdout without launching the browser UI

---

## Requirements

### Go 1.22+

```powershell
winget install GoLang.Go
go version
```

---

## Build + run

### Windows (PowerShell)

```powershell
git clone https://github.com/0xDanje/azprowl.git
cd azprowl
go build -o azprowl.exe ./cmd/azprowl
.\azprowl.exe
```

### Linux / macOS

```bash
git clone https://github.com/0xDanje/azprowl.git
cd azprowl
go build -o azprowl ./cmd/azprowl
./azprowl
```

Opens `http://127.0.0.1:8080` automatically. Pass `-no-open` to skip the browser launch.

---

## Architecture

- **Single binary** — Go stdlib only, no cgo. Cross-compiles to Linux / macOS
- **bbolt token store** at `~/.azprowl.db` — one file, no daemon
- **SSE streaming** — every recon flow streams structured log lines + structured result events; the UI parses both
- **Embedded UI** — `internal/server/ui` is embedded via `//go:embed`, the binary serves its own assets

---

## License

MIT — see [LICENSE](LICENSE).

For authorized security testing only. See [SECURITY.md](SECURITY.md) for
vulnerability disclosure and [CONTRIBUTING.md](CONTRIBUTING.md) for how
to send a patch.
