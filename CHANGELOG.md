# Changelog

All notable changes to AzProwl will be documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- `LICENSE` (MIT), `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
  `CHANGELOG.md` for the first OSS release.
- Per-token, per-section client-side cache. Compute / Key Vault /
  Storage / Logic Apps now persist their last successful enumeration to
  localStorage and rehydrate it on page reload + token switch. Failed
  re-runs leave the previous data on screen instead of blanking the
  view.

### Changed
- Storage Explorer Browse no longer hides the parent table or scrolls
  the new card into the viewport. Switching between accounts is a
  single click.
- Resources page subtitle tightened.
- Key Vault form: Vault Name hint shortened to `(optional filter)`.

### Fixed
- README hero image: pointed at the actual logo file in
  `internal/server/ui/logo.png` (the previous path was broken on
  GitHub).
- Section cache now restores card visibility, not just `<tbody>` HTML,
  so refresh + token switch repaints the right cards.

### Removed
- Stale `KV Recon` / `Storage Recon` / `Blob Browser` strings in
  operator-visible banners and persisted token labels — replaced with
  the current `Key Vault` / `Storage` / `Storage Explorer` names.
- Internal `ARK` design-reference comments throughout the embedded UI.
- Tracked `.vscode/settings.json`, `.claude/launch.json`, `tasks/todo.md`
  and the empty `KVOutput/` / `StorageOutput/` directories.
