# azprowl style + integration contract (v1)

Every refactored tab must obey these rules. They were derived from the Entra
ID tab and are how we keep ten different services from drifting into ten
different UIs.

Workers should **read `internal/server/ui/index.html`'s `#sec-entra` block +
`internal/server/ui/app.js` `runUsersEnum` / `renderUsersTable` /
`renderInteresting` as the gold-standard reference implementation.** When in
doubt, match what Entra does.

---

## 1. Severity model (5 buckets)

```js
var ENTRA_SEV_ORDER = { critical: 0, high: 1, medium: 2, low: 3, none: 4 };
```

Each tab defines a per-row `<x>Sev(row)` helper returning one of those
keywords. Examples already in `app.js`: `userSev`, `spSev`, `groupSev`,
`roleSev`, `deviceSev`, `appSev`, `capSev`, `adminUnitSev`, `oauthGrantSev`.

**Sort** every table with the shared helper:
```js
rows = sortBySeverity(rows, mySev, 'displayName');
```

Bucket high → low, then alphabetic on `labelKey` within each bucket.

## 2. Row classes (no backgrounds — only the badges paint)

```js
var rowCls = entraRowCls(mySev(row));
// → 'entra-critical' | 'entra-high' | 'entra-medium' | 'entra-low' | ''
```

These classes are already in `styles.css` and **deliberately have no
background paint**. Severity reads off the badges in the cells. Do NOT
add `background:` rules per row class.

`entra-low` keeps an `opacity: 0.65` because it's a *state* cue
(disabled / unmanaged), not a severity highlight.

## 3. Badges (with underglow)

Use these classes for any pill / chip:

| Class | Use |
|---|---|
| `entra-badge` | Neutral baseline |
| `entra-badge-accent` | Info / "this property is set" |
| `entra-badge-warn` | Notable / "watch this" |
| `entra-badge-danger` | Alarm / "real attack path" |
| `entra-badge-ok` | Success / known-good |

All four colored variants have a `box-shadow: 0 0 8-10px -2px <color>`
underglow in `#sec-entra`. Workers that put badges OUTSIDE `#sec-entra`
need to scope a copy of those rules to their section, OR use the same
classes inside their own page section's id.

Wrap multiple badges in `<span class="entra-badge-row">` for proper
flex-wrap layout.

## 4. Table density (inside the section)

```css
#sec-<your-section> table       { font-size: 13px; }
#sec-<your-section> thead th    { padding: 5px 8px; font-size: 11px; }
#sec-<your-section> tbody td    { padding: 4px 8px; line-height: 1.35; }
#sec-<your-section> .badge      { font-size: 10px; padding: 1px 5px; }
```

Just copy the `#sec-entra` density block, swap the id. This is the
ONLY scoped CSS each tab must add.

## 5. Cell typography rules

- **First cell** is always `<b>` + the row's primary identifier
- Other text cells get `class="dim"` — sets `color: var(--color-fg-dim)`
- GUIDs / IDs use `class="mono dim"` + 8-char truncation with `…`
- Mono labels: `class="mono small"`
- Use `fmt()` for nullable values (renders an em-dash for empties)
- Use `fmtDate()` for ISO timestamps

## 6. Click-to-detail

Every row that has additional data to drill into renders with:

```js
'<tr ' + (rowCls ? 'class="' + rowCls + '" ' : '') +
'data-row-id="' + esc(row.id || '') + '" data-cat="<my-cat-name>">' +
```

The global delegated click handler in `app.js` already handles toggle +
highlight + expansion. Define your category in `entraDetailFor(cat, rowId)`
by adding a branch:

```js
else if (cat === 'mythings') {
  var enrichment = /* cross-cache lookup */;
  if (enrichment) {
    html += '<div class="entra-detail-meta">…</div>';
  }
}
```

Plus add an `ENTRA_DATA_ACCESSORS['mythings'] = function() { return gMyThingsData; }`
entry so the generic detail renderer can find your row data + export wires.

## 7. Per-tab export

In your tab's toolbar:

```html
<button class="btn-ghost btn-sm" onclick="downloadEntra('mythings','json')">JSON</button>
<button class="btn-ghost btn-sm" onclick="downloadEntra('mythings','csv')">CSV</button>
```

Once you've added the ENTRA_DATA_ACCESSORS entry above, this just works.

## 8. Page-title row + status

```html
<div class="page-title" style="display:flex;align-items:center;gap:14px">
  <span>My Service</span>
  <button class="btn-primary" id="myRunBtn" style="margin-left:auto">▶ Enumerate</button>
</div>
<div class="entra-status-row">
  <span class="status" id="myStatus"><span class="spinner"></span><span id="myStatusText"></span></span>
</div>
```

`.entra-status-row` is a generic class — reuse it. The status line wraps to
multiple lines on narrow viewports.

## 9. Action-narrative status

```js
showStatus('my', 'running', 'Enumerating storage accounts via ARM…');
// then on done:
showStatus('my', 'done', '✓ Enumerated 47 accounts (3 public-blob, 12 disabled, 32 normal)');
// on partial failure:
showStatus('my', 'done', '⚠ 6 ok, 1 failed — Logic Apps: 403 InsufficientPermissions');
```

Counts + reason. No silent "Done." messages.

## 10. Findings → Most Interesting (optional)

If your service has cross-cutting findings worth surfacing on the page-level
summary, push to `gFindings[<your category>]` with the same shape Entra
uses:

```js
pushFinding('Storage', 'critical', accountName,
  'Public blob access enabled on container "data" — anonymous read works',
  { /* extras for detail rendering */ });
```

`renderInteresting()` automatically picks up critical + high severity
findings and groups them by category in the Most Interesting tab.

## 11. Constraints — what NOT to do

- ❌ Don't add `background:` paint on row severity classes. Severity is on
  badges only.
- ❌ Don't add `border-radius` on hover/active rows — sit flush in the list.
- ❌ Don't introduce new "pill" or "card" widgets when an existing
  `.card`/`.entra-badge` combination would do.
- ❌ Don't write inline `style="font-size:..."` escapes. If the global
  cell typography rules need tweaking for your tab, do it via the
  section-scoped density block from Rule 4.
- ❌ Don't modify shared CSS rules (`.nav-link`, `.status`, `.spinner`,
  `.shell-nav`, `.entra-badge*`, `.entra-row-selected`, etc.). Append
  your scoped rules at the END of `styles.css`.
- ❌ Don't add new top-level globals to `app.js` unless they're
  category-scoped (`gMyThingsData` etc.). Use the `ENTRA_DATA_ACCESSORS`
  pattern for cross-cache access.
- ❌ Don't edit other tabs' code unless you're explicitly given that
  scope.
- ❌ Don't change `server.go`'s existing route patterns or middleware.
  New routes are appended in the `mux.HandleFunc(…)` block; new
  handlers go after the matching existing handler.

## 12. Build + verify

Every change must build cleanly:

```
cd /g/azprowl && go build -o azprowl.exe ./cmd/azprowl
```

Build failure = your patch isn't done. The orchestrator will not merge
broken patches.

## 13. Commit message style

Each commit follows the same shape the rest of the repo uses — short
subject, explanation under it. Examples to mirror:

```
Storage Recon: inline table + severity buckets; drop log-only render

Storage Recon was log-output-only. Operator had to tail the log box
to see what was happening; no in-UI table of accounts/containers.

Renders inline now per the style contract: ...
```

Co-author trailer:
```
Co-Authored-By: Claude Opus 4.7 <noreply@anthropic.com>
```
