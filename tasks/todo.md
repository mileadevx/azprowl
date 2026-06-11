# azprowl Roadmap

Fork direction: streamlined Azure-enumeration tool, native Go, web UI.
Upstream: github.com/0xDanje/azprowl (origin + upstream both point here for now).
Working branch: main.

## Phase I — Resources page (slim ARK-style docs catalog)

Goals (locked via PM interview):
- Nav placement: bottom, standalone (`<hr class="nav-divider">` above)
- Function scope: Enum + Auth — 16 doc pages total
- Storage: embedded markdown files (`internal/resources/docs/*.md` via `embed.FS`)
- Doc fields per page (slim): **Purpose**, **Required scope**, **What gets logged**, **Detection signals**, **References**

### Doc inventory (16 files, kebab-case slugs)

Auth (3) — `auth/`
- `device-code-phishing.md`
- `foci-exchange.md`
- `cert-auth.md`

Identity / Entra (7) — `entra/`
- `users.md`
- `service-principals.md`
- `groups.md`
- `directory-roles.md`
- `applications.md`
- `devices.md`
- `conditional-access.md`

Data (2) — `data/`
- `onedrive.md`
- `storage-explorer.md`

Azure (4) — `azure/`
- `azure-enum.md`
- `kv-recon.md`
- `storage-recon.md`
- `logic-apps.md`

### I1 — Backend
- [ ] `internal/resources/` package: `embed.FS` for `docs/`, `Doc{id,title,category,order,body}` struct, frontmatter parser (`---\ntitle: ...\n---`), `List() []DocMeta`, `Get(id) (Doc, error)`
- [ ] Server routes: `GET /api/resources` (sorted list grouped by category), `GET /api/resources/{id}` (raw markdown + meta)
- [ ] Build clean

### I2 — Markdown docs (16 files)
- [ ] Write each doc in the slim 5-section format
- [ ] Per doc YAML frontmatter: `title`, `category`, `order`
- [ ] References point to MS Learn / Graph reference / known threat-research blogs where applicable

### I3 — Frontend
- [ ] Sidebar: new bottom group `<hr class="nav-divider">` + `<button class="nav-link" data-section="resources">` with a "book" SVG icon
- [ ] `#sec-resources` section — 2-col layout mirroring ARK's `.resources-layout`: left search + grouped item list, right article body
- [ ] CSS: `.resources-layout` / `-list` / `-search` / `-group` / `-item[s]` / `-body` using existing token system
- [ ] JS: fetch `/api/resources` on first nav; click an item → fetch `/api/resources/{id}` → render
- [ ] Tiny client-side markdown renderer (no external lib): `#`/`##`/`###` headings, `**bold**`, `` `code` ``, ``` fenced code blocks ```, `- ` lists, `> ` quotes, `[txt](url)` links, paragraphs
- [ ] Persist last-viewed doc id in `localStorage.azp.resources.lastDoc` so reopening the page re-selects it

### I4 — Verify
- [ ] Build clean
- [ ] Smoke: `GET /api/resources` returns 16 items grouped by category; `GET /api/resources/users` returns the Entra Users doc; clicking through every doc in the UI renders without console errors
- [ ] Auto-launch per rule
- [ ] Commit

### Edge cases tracked
- Empty article body before a doc is selected → "Pick a doc on the left" empty state
- Search filter spans every category; no result → "no matches" row
- Markdown renderer must escape raw HTML (treat as text) to avoid XSS from doc edits
- Nav-key 1–9 keyboard shortcuts still bind by position — Resources will land on key `0` (10th nav-link)
- Section flex layout: `.section.active { display: flex }` already set; Resources page reuses the 2-col grid pattern from Tokens

## Phase A — Validate & fix in place ✓ (commit 39d35b1)

- [x] Fix `sensitive_perms.go:83` stray `)` in pattern
- [x] Hide dead `App Roles` nav item
- [x] Guard `openDB` failure in `server.go` — refuse to start
- [x] Bump `go.mod` from `go 1.20` to `go 1.22`
- [x] Trim README — removed 285 lines of duplicates
- [x] Verify build clean + smoke-test server boot

## Phase B — Restructure for growth ✓ (commits f0794f3, d0e942e)

- [x] Split `ui/index.html` into `ui/{index.html, styles.css, app.js}`
- [x] Switch to `embed.FS` for the whole `ui/` tree
- [x] Move root `.go` files into `internal/{auth,kv,storage,graph,enum,logicapps,server,store,arm,output,sse}/`
- [x] Promote `main.go` to `cmd/azprowl/main.go`
- [x] Verify build clean after move; smoke-test all endpoints byte-identical

## Phase F — Branding + risk view ✓ (commits 6d99349, 3eaf718, b16353b)

- [x] **F1** — brand: "AZ Prowl" → "AZProwl"; gradient flips to crimson (#ef4444 → #b91c1c); drop tagline + identity-strip "Pick one" hint
- [x] **F2** — collapse FOCI sidebar entry into the Tokens detail panel as the third inner tab (Info / JWT / FOCI Exchange). Source token = locally-selected row
- [x] **F3** — Entra ★ Most Interesting first sub-tab + per-row risk colorization across Users/SPs/Groups/Roles/Apps/Devices/CAPs. Tier-0 directory roles get a TIER 0 badge

## Phase E — Mirror ARK UI ✓ (commits b2e5132, 17054d0, 3960a99, 8fac92c, 8ce3929)

- [x] **E1** — meta-strip header. "AZ Prowl" with linear-gradient text + 4s ark-breathe glow. Drop logo + Red Team pill + theme toggle. Exit button → POST /api/shutdown
- [x] **E2** — identity bar restyled to ARK's identity-tab-on look: 1.5px blue border + 16px outer glow + inset 12px tint; expired = pulse-urgent animation
- [x] **E3** — Tokens page is now a 3-col ARK IdentitiesView grid (22rem  •  1fr  •  24rem): device code strip on top, then Stored Tokens list + JWT Inspector + Add Token. Row click drives the detail panel; star ★ sets the global active token
- [x] **E4** — Entra ID page consolidates 7 separate panels into one tabbed view (sv-fn-tabs strip mirroring ARK's services/entra layout). Sidebar Identity group collapses to a single entry

## Phase D — UI overhaul ✓ (commits 1ec670b, 5b51207, 7766a7e, 783b375, e27dc04)

- [x] **D1** — port ARK tokens.css; rewrite styles.css to consume tokens; drop crimson
- [x] **D2** — 40px identity strip + `window.azpToken` global active-token engine; star indicator in Tokens table
- [x] **D3** — backend accepts tokenId for /run, /storage-run, /enum-run; strip per-panel `<select class="token-sel">` from every recon panel; delete dead auto-fill helpers
- [x] **D4** — sidebar by kill chain: Access → Identity → Data → Azure → Lateral
- [x] **D5** — moon/sun theme toggle (data-theme attr + localStorage); legacy var compat aliases in tokens.css

## Phase C — Port ARK enumeration modules (streamlined)

Doctrine: barebones port. Match style of `internal/graph/graph.go`. No OPSEC
engine, no jitter, no audiences, no dispatcher.

- [x] **Entra MVP** (commit 54569a5) — Users (richer), Service Principals, Groups, Directory Roles + members
  - Replaces /api/graph/users → /api/entra/users
  - Sidebar split: "Entra ID" + "Graph" groups
  - Dropped dead `approles` JS block (Phase A nav removal had left a null-deref landmine)
- [ ] Entra phase 2 — Devices (richer than Graph stub), Applications (richer), CAPs (move to Entra section)
- [ ] Exchange — folders, messages, delegates, transport rules
- [ ] SharePoint — sites, drives, files, sharing links (pairs with existing OneDrive)
- [ ] Compute — VMs, VMSS, disks, extensions (pairs with existing ARM)
- [ ] Databases — Cosmos, SQL data-plane recon
- [ ] (Optional) Intune, PowerPlatform, Containers, AppServices

## Review

**Phase A** — 8 fixes shipped clean. Found two latent bugs while doing audit:
the stray `)` in sensitive_perms pattern and the openDB nil-panic landmine.

**Phase B** — Restructure went smoother than expected because every cross-file
reference was already at package scope. Net LOC went *down* (-176) after the
move because shared types stopped being duplicated. The byte-identical UI
served from the new embed.FS confirms the restructure was non-behavioral.

**Phase C MVP** — Entra port came together fast (~500 LOC) by mirroring the
existing graph package style. Hidden bonus: caught Phase A's dead approles JS
landmine — every panel after it (Logic Apps, Cert Auth, FOCI, Blob Browser)
was actually broken in-browser since A. Now fixed.
