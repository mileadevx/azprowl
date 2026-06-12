package auth

import (
	"fmt"
	"time"

	"azprowl/internal/sse"
	"azprowl/internal/store"
)

// ExchangeAndAnnounce trades a refresh token for an access token on the
// requested scope, persists the result as a new TokenEntry (so it
// surfaces in the Tokens list on the Tokens and Auth page), and emits
// a `[TOKEN_MINTED]|<label>|<scope>|<expiresIn>` marker line on logCh
// so the UI can toast and refresh the token strip.
//
// label is shown both as the persisted entry's Label and inside the
// SSE marker. Pass something descriptive like "graph-cli → ARM (Key
// Vault recon)" so the operator can tell at a glance what spawned it.
//
// If store.Save fails the function still returns the access token —
// recon should not abort just because we couldn't pollute the token
// list — but it logs a warning so the operator notices.
func ExchangeAndAnnounce(logCh chan<- string, src store.TokenEntry, scope, label string) (string, error) {
	at, rt, exp, err := Exchange(src.TenantID, src.ClientID, src.RefreshToken, scope)
	if err != nil {
		return "", err
	}
	if rt == "" {
		rt = src.RefreshToken
	}
	entry := store.TokenEntry{
		Label:        label,
		TenantID:     src.TenantID,
		ClientID:     src.ClientID,
		AccessToken:  at,
		RefreshToken: rt,
		ExpiresAt:    time.Now().Add(time.Duration(exp) * time.Second),
		Scopes:       scope,
	}
	if saveErr := store.Save(entry); saveErr != nil {
		if logCh != nil {
			sse.Warn(logCh, "Token persist failed for %s: %v", scope, saveErr)
		}
	}
	if logCh != nil {
		// Raw marker line (no [+]/[*] prefix) so the frontend can detect
		// it with a startsWith check and avoid rendering it in the log box.
		logCh <- fmt.Sprintf("[TOKEN_MINTED]|%s|%s|%d", label, scope, exp)
	}
	return at, nil
}

// MintLabel formats a descriptive label for the child token spawned
// from a parent token's refresh. Falls back to a standalone label when
// the parent has no name.
func MintLabel(parent, target string) string {
	if parent == "" {
		return "Minted: " + target
	}
	return parent + " → " + target
}
