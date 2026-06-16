package auth

import (
	"fmt"
	"time"

	"azprowl/internal/sse"
	"azprowl/internal/store"
)

// reuseSkew leaves a small safety margin on cached tokens so a token
// that's about to expire isn't reused for what could be a long-running
// recon. 60-s skew matches what most Azure SDKs default to.
const reuseSkew = 60 * time.Second

// findReusableToken scans the store for an unexpired access token that
// matches (tenant, client, scope) on the source. Returns the entry +
// true when one is found.
//
// Match is exact on scope. A token minted for "https://vault.azure.net/
// .default" won't be reused for ".default offline_access" even though
// the data-plane access would work — keeping it strict avoids surprise
// scope coercion if the recon flow later writes against a scope the
// cached token didn't actually consent to.
func findReusableToken(tenantID, clientID, scope string) (store.TokenEntry, bool) {
	all, err := store.List()
	if err != nil {
		return store.TokenEntry{}, false
	}
	cutoff := time.Now().Add(reuseSkew)
	for _, t := range all {
		if t.TenantID != tenantID || t.ClientID != clientID || t.Scopes != scope {
			continue
		}
		if t.AccessToken == "" || t.ExpiresAt.Before(cutoff) {
			continue
		}
		return t, true
	}
	return store.TokenEntry{}, false
}

// ExchangeAndAnnounce trades a refresh token for an access token on the
// requested scope, persists the result as a new TokenEntry (so it
// surfaces in the Tokens list on the Tokens and Auth page), and emits
// a `[TOKEN_MINTED]|<label>|<scope>|<expiresIn>` marker line on logCh
// so the UI can toast and refresh the token strip.
//
// Before minting it checks the store for an existing unexpired token
// matching (tenant, client, scope). If one is found it's reused —
// avoids spawning a new entry on every recon run and avoids the
// directory sign-in log entry that a fresh refresh-token exchange
// generates.
//
// label is shown both as the persisted entry's Label and inside the
// SSE marker. Pass something descriptive like "graph-cli → ARM (Key
// Vault recon)" so the operator can tell at a glance what spawned it.
//
// If store.Save fails the function still returns the access token —
// recon should not abort just because we couldn't pollute the token
// list — but it logs a warning so the operator notices.
func ExchangeAndAnnounce(logCh chan<- string, src store.TokenEntry, scope, label string) (string, error) {
	// Reuse path — cheaper, quieter, and avoids the sign-in log entry.
	if cached, ok := findReusableToken(src.TenantID, src.ClientID, scope); ok {
		if logCh != nil {
			remaining := time.Until(cached.ExpiresAt).Round(time.Second)
			sse.OK(logCh, "Reusing cached %s token (expires in %s)", scope, remaining)
		}
		return cached.AccessToken, nil
	}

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
