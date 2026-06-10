# azprowl Roadmap

Fork direction: streamlined Azure-enumeration tool, native Go, web UI.
Upstream: github.com/0xDanje/azprowl (origin + upstream both point here for now).
Working branch: main.

## Phase A — Validate & fix in place

- [ ] Fix `sensitive_perms.go:83` stray `)` in pattern (silent never-match bug)
- [ ] Hide dead `App Roles` nav item (no backend handler; will be replaced in Phase C Entra port)
- [ ] Guard `openDB` failure in `server.go` — refuse to start instead of nil-panicking on first Save
- [ ] Bump `go.mod` from `go 1.20` to `go 1.22` (matches README requirement)
- [ ] Trim README — remove the duplicated cert-auth/web-UI/install sections
- [ ] Verify build clean + smoke-test server boot

## Phase B — Restructure for growth

- [ ] Move root `.go` files into `internal/{auth,kv,storage,graph,enum,logicapps,server,store}/` packages
- [ ] Promote `main.go` to `cmd/azprowl/main.go`
- [ ] Split `ui/index.html` into `ui/{index.html, styles.css, app.js}` + section partials
- [ ] Switch from `//go:embed ui/index.html` to `embed.FS` for the whole `ui/` tree
- [ ] Verify build clean after move; smoke-test all SSE endpoints

## Phase C — Port ARK enumeration modules (streamlined)

Each port = its own commit. Each adds a sidebar section + table panel.

- [ ] **Entra** (first) — users, service principals, groups, directory roles, devices, applications
  - Replace the dead App Roles nav with real Directory Role Assignments
  - Fill the README's overstated Graph claims (SPs, Groups, etc.)
- [ ] Exchange — folders, messages, delegates, transport rules
- [ ] SharePoint — sites, drives, files, sharing links (pairs with existing OneDrive)
- [ ] Compute — VMs, VMSS, disks, extensions (pairs with existing ARM)
- [ ] Databases — Cosmos, SQL data-plane recon
- [ ] (Optional) Intune, PowerPlatform, Containers, AppServices

## Review

_filled in at the end of each phase_
