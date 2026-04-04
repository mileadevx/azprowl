package main

import (
	"fmt"
	"strings"
)

// ── Types ─────────────────────────────────────────────────────────────────────

// EnumConfig holds all parameters for an Azure Enumeration run.
type EnumConfig struct {
	RefreshToken string
	ClientID     string
	TenantID     string
}

// EnumResource represents a single Azure resource with its computed permissions
// and risk classification.
type EnumResource struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Type         string   `json:"type"`
	Permissions  []string `json:"permissions"`
	RiskLevel    string   `json:"riskLevel"`    // "critical", "high", "medium", "low"
	IsAdmin      bool     `json:"isAdmin"`
	CriticalPerms []string `json:"criticalPerms,omitempty"`
	HighPerms     []string `json:"highPerms,omitempty"`
	MediumPerms   []string `json:"mediumPerms,omitempty"`
}

// ── ARM resource listing ──────────────────────────────────────────────────────

type armResource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Location string `json:"location"`
}

type armResourceList struct {
	Value    []armResource `json:"value"`
	NextLink string        `json:"nextLink"`
}

const armResourceAPI = "2021-04-01"

// ListAllSubscriptions returns every subscription visible to the token.
func ListAllSubscriptions(armToken string) ([]Subscription, error) {
	uri := fmt.Sprintf("%s/subscriptions?api-version=%s", armBase, armSubAPI)
	var all []Subscription
	for uri != "" {
		var page subscriptionList
		if err := armGet(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// ListResourcesInSubscription returns all ARM resources in a subscription.
func ListResourcesInSubscription(armToken, subID string) ([]armResource, error) {
	uri := fmt.Sprintf("%s/subscriptions/%s/resources?api-version=%s",
		armBase, subID, armResourceAPI)
	var all []armResource
	pages := 0
	for uri != "" && pages <= 30 {
		var page armResourceList
		if err := armGet(armToken, uri, &page); err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
		pages++
	}
	return all, nil
}

// GetPermissionsForResource fetches the effective permissions on any ARM resource.
func GetPermissionsForResource(armToken, resourceID string) ([]string, error) {
	uri := fmt.Sprintf("https://management.azure.com%s/providers/Microsoft.Authorization/permissions?api-version=%s",
		resourceID, armPermAPI)

	var list permissionList
	if err := armGet(armToken, uri, &list); err != nil {
		// 403 means no IAM read access — return empty, not error
		if strings.Contains(err.Error(), "HTTP 403") {
			return nil, nil
		}
		return nil, err
	}

	perms := make(map[string]bool)
	for _, block := range list.Value {
		actions := setFromSlice(block.Actions)
		notActions := setFromSlice(block.NotActions)
		dataActions := setFromSlice(block.DataActions)
		notDataActions := setFromSlice(block.NotDataActions)

		for a := range actions {
			if !notActions[a] {
				perms[a] = true
			}
		}
		for a := range dataActions {
			if !notDataActions[a] {
				perms[a] = true
			}
		}
	}

	out := make([]string, 0, len(perms))
	for p := range perms {
		out = append(out, p)
	}
	return out, nil
}

// ── Permission analysis ───────────────────────────────────────────────────────

// fnMatch implements simple wildcard matching compatible with Python's fnmatch:
// * matches anything, ? matches one char. Case-insensitive.
func fnMatch(pattern, name string) bool {
	p := strings.ToLower(pattern)
	n := strings.ToLower(name)
	return matchWild(p, n)
}

func matchWild(pattern, name string) bool {
	for len(pattern) > 0 {
		switch pattern[0] {
		case '*':
			// Skip consecutive stars
			for len(pattern) > 0 && pattern[0] == '*' {
				pattern = pattern[1:]
			}
			if len(pattern) == 0 {
				return true
			}
			for i := 0; i <= len(name); i++ {
				if matchWild(pattern, name[i:]) {
					return true
				}
			}
			return false
		case '?':
			if len(name) == 0 {
				return false
			}
			pattern = pattern[1:]
			name = name[1:]
		default:
			if len(name) == 0 || pattern[0] != name[0] {
				return false
			}
			pattern = pattern[1:]
			name = name[1:]
		}
	}
	return len(name) == 0
}

// AnalyzePermissions classifies each permission into critical/high/medium/low
// using the sensitive_combinations and very_sensitive_combinations lists.
func AnalyzePermissions(permissions []string) (critical, high, medium, low []string) {
	criticalSet := make(map[string]bool)
	highSet := make(map[string]bool)

	// Check very sensitive combinations (→ critical)
	for _, combo := range VerySensitiveCombinations {
		if comboMatched(combo, permissions) {
			for _, pattern := range combo {
				for _, perm := range permissions {
					if fnMatch(pattern, perm) || fnMatch(perm, pattern) {
						criticalSet[perm] = true
					}
				}
			}
		}
	}

	// Check sensitive combinations (→ high)
	for _, combo := range SensitiveCombinations {
		if comboMatched(combo, permissions) {
			for _, pattern := range combo {
				for _, perm := range permissions {
					if fnMatch(pattern, perm) || fnMatch(perm, pattern) {
						if !criticalSet[perm] {
							highSet[perm] = true
						}
					}
				}
			}
		}
	}

	// Everything else → classify by simple heuristics
	for _, perm := range permissions {
		if criticalSet[perm] || highSet[perm] {
			continue
		}
		lp := strings.ToLower(perm)
		if strings.Contains(lp, "/write") || strings.Contains(lp, "/action") ||
			strings.Contains(lp, "/delete") || strings.Contains(lp, "credential") ||
			strings.Contains(lp, "password") || strings.Contains(lp, "listkeys") {
			medium = append(medium, perm)
		} else {
			low = append(low, perm)
		}
	}

	for p := range criticalSet {
		critical = append(critical, p)
	}
	for p := range highSet {
		high = append(high, p)
	}
	return
}

// comboMatched returns true if every pattern in the combo is satisfied by at
// least one permission.
func comboMatched(combo, permissions []string) bool {
	for _, pattern := range combo {
		found := false
		for _, perm := range permissions {
			if fnMatch(pattern, perm) || fnMatch(perm, pattern) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// IsAdminAccess checks whether the permissions indicate Owner/admin-level access.
func IsAdminAccess(permissions []string) bool {
	for _, p := range permissions {
		lp := strings.ToLower(p)
		if lp == "*" || lp == "*/*" {
			return true
		}
		adminSuffixes := []string{"/action", "/write", "/create", "/update"}
		if strings.HasPrefix(lp, "*/") {
			for _, suffix := range adminSuffixes {
				if strings.HasSuffix(lp, suffix) {
					return true
				}
			}
		}
	}
	return false
}

// overallRisk picks the highest risk level from the classified permissions.
// resourceType scopes which resources can be classified as "critical" —
// only Key Vault and Storage resources can reach critical; all others cap at high.
func overallRisk(critical, high, medium []string, resourceType string) string {
	allowCritical := false
	rt := strings.ToLower(resourceType)
	if strings.Contains(rt, "keyvault") || strings.Contains(rt, "storage") || rt == "subscription" {
		allowCritical = true
	}

	if len(critical) > 0 && allowCritical {
		return "critical"
	}
	if len(critical) > 0 || len(high) > 0 {
		return "high"
	}
	if len(medium) > 0 {
		return "medium"
	}
	return "low"
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func setFromSlice(sl []string) map[string]bool {
	m := make(map[string]bool, len(sl))
	for _, s := range sl {
		m[s] = true
	}
	return m
}

// ── Orchestrator ──────────────────────────────────────────────────────────────

// RunEnumRecon enumerates Azure subscriptions, resources, and permissions,
// then classifies each resource's permissions by risk level.
// Output is streamed as log lines to logCh (same pattern as KV/Storage recon).
func RunEnumRecon(cfg EnumConfig, logCh chan<- string) {

	// ── Phase 1 — Token Acquisition ──────────────────────────────
	logBanner(logCh, "PHASE 1 — TOKEN ACQUISITION")

	logInfo(logCh, "Requesting ARM access token (management.azure.com)...")
	armToken, _, _, err := exchangeToken(
		cfg.TenantID, cfg.ClientID, cfg.RefreshToken,
		"https://management.azure.com/.default",
	)
	if err != nil {
		logFail(logCh, "ARM token failed: %v", err)
		return
	}
	logOK(logCh, "ARM token acquired. Preview: %s", tokenPreview(armToken))

	// ── Phase 2 — Subscription Discovery ─────────────────────────
	logBanner(logCh, "PHASE 2 — SUBSCRIPTION DISCOVERY")

	logInfo(logCh, "Enumerating all subscriptions...")
	subs, err := ListAllSubscriptions(armToken)
	if err != nil {
		logFail(logCh, "Subscription discovery failed: %v", err)
		return
	}
	if len(subs) == 0 {
		logWarn(logCh, "No subscriptions found.")
		return
	}
	logOK(logCh, "Found %d subscription(s):", len(subs))
	for _, s := range subs {
		logCh <- fmt.Sprintf("    %s (%s) [%s]", s.DisplayName, s.SubscriptionID, s.State)
	}

	// Collect all enumerated resources across subscriptions
	var allResults []EnumResource

	for _, sub := range subs {
		if !strings.EqualFold(sub.State, "Enabled") {
			logWarn(logCh, "Skipping disabled subscription: %s", sub.DisplayName)
			continue
		}

		logCh <- ""
		logCh <- strings.Repeat("=", 63)
		logCh <- fmt.Sprintf("  SUBSCRIPTION: %s (%s)", sub.DisplayName, sub.SubscriptionID)
		logCh <- strings.Repeat("=", 63)

		// ── Phase 3 — Subscription-Level Permissions ──────────────
		logBanner(logCh, "PHASE 3 — SUBSCRIPTION PERMISSIONS: "+sub.DisplayName)

		subResourceID := fmt.Sprintf("/subscriptions/%s", sub.SubscriptionID)
		subPerms, err := GetPermissionsForResource(armToken, subResourceID)
		if err != nil {
			logFail(logCh, "Subscription permission check failed: %v", err)
		} else if len(subPerms) > 0 {
			isAdmin := IsAdminAccess(subPerms)
			critical, high, medium, low := AnalyzePermissions(subPerms)
			risk := overallRisk(critical, high, medium, "subscription")

			res := EnumResource{
				ID:            subResourceID,
				Name:          sub.DisplayName,
				Type:          "subscription",
				Permissions:   subPerms,
				RiskLevel:     risk,
				IsAdmin:       isAdmin,
				CriticalPerms: critical,
				HighPerms:     high,
				MediumPerms:   medium,
			}
			allResults = append(allResults, res)

			if isAdmin {
				logCh <- ""
				logCh <- "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
				logCh <- "  ADMINISTRATOR ACCESS DETECTED"
				logCh <- fmt.Sprintf("  Principal has Owner/Admin access on subscription %s", sub.SubscriptionID)
				logCh <- "!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!"
				logCh <- ""
				logInfo(logCh, "Skipping resource enumeration — full admin on this subscription.")
				continue
			}

			logPermSummary(logCh, "Subscription", sub.DisplayName, risk, critical, high, medium, low)
		} else {
			logInfo(logCh, "No permissions on subscription (may lack IAM read access).")
		}

		// ── Phase 4 — Resource Enumeration ────────────────────────
		logBanner(logCh, "PHASE 4 — RESOURCE ENUMERATION: "+sub.DisplayName)

		logInfo(logCh, "Listing resources...")
		resources, err := ListResourcesInSubscription(armToken, sub.SubscriptionID)
		if err != nil {
			logFail(logCh, "Resource listing failed: %v", err)
			continue
		}
		if len(resources) == 0 {
			logWarn(logCh, "No resources found in subscription.")
			continue
		}
		logOK(logCh, "Found %d resource(s). Checking permissions...", len(resources))

		// ── Phase 5 — Per-Resource Permission Analysis ────────────
		logBanner(logCh, "PHASE 5 — PERMISSION ANALYSIS: "+sub.DisplayName)

		for i, res := range resources {
			perms, err := GetPermissionsForResource(armToken, res.ID)
			if err != nil {
				logFail(logCh, "[%d/%d] %s — permission check failed: %v", i+1, len(resources), res.Name, err)
				continue
			}
			if len(perms) == 0 {
				continue
			}

			isAdmin := IsAdminAccess(perms)
			critical, high, medium, low := AnalyzePermissions(perms)
			risk := overallRisk(critical, high, medium, res.Type)

			er := EnumResource{
				ID:            res.ID,
				Name:          res.Name,
				Type:          res.Type,
				Permissions:   perms,
				RiskLevel:     risk,
				IsAdmin:       isAdmin,
				CriticalPerms: critical,
				HighPerms:     high,
				MediumPerms:   medium,
			}
			allResults = append(allResults, er)

			logPermSummary(logCh, res.Type, res.Name, risk, critical, high, medium, low)
		}
	}

	// ── Phase 6 — Summary ─────────────────────────────────────────
	logBanner(logCh, "PHASE 6 — SUMMARY")

	var nCritical, nHigh, nMedium, nLow, nAdmin int
	for _, r := range allResults {
		switch r.RiskLevel {
		case "critical":
			nCritical++
		case "high":
			nHigh++
		case "medium":
			nMedium++
		default:
			nLow++
		}
		if r.IsAdmin {
			nAdmin++
		}
	}

	logOK(logCh, "Enumeration complete. %d resources analyzed.", len(allResults))
	logCh <- fmt.Sprintf("    Critical : %d", nCritical)
	logCh <- fmt.Sprintf("    High     : %d", nHigh)
	logCh <- fmt.Sprintf("    Medium   : %d", nMedium)
	logCh <- fmt.Sprintf("    Low      : %d", nLow)
	if nAdmin > 0 {
		logCh <- fmt.Sprintf("    Admin    : %d resource(s) with Owner/Admin access", nAdmin)
	}

	// Emit JSON results as a special event the UI can parse
	logCh <- "___ENUM_RESULTS_START___"
	for _, r := range allResults {
		logCh <- fmt.Sprintf("ENUMRES|%s|%s|%s|%s|%v|%d|%d|%d|%s|%s|%s",
			r.ID, r.Name, r.Type, r.RiskLevel, r.IsAdmin,
			len(r.CriticalPerms), len(r.HighPerms), len(r.MediumPerms),
			strings.Join(r.CriticalPerms, ","),
			strings.Join(r.HighPerms, ","),
			strings.Join(r.MediumPerms, ","))
	}
	logCh <- "___ENUM_RESULTS_END___"
}

// logPermSummary logs a formatted permission summary for a single resource.
func logPermSummary(logCh chan<- string, resType, name, risk string, critical, high, medium, low []string) {
	total := len(critical) + len(high) + len(medium) + len(low)
	prefix := "[+]"
	switch risk {
	case "critical":
		prefix = "[!!!]"
	case "high":
		prefix = "[!!]"
	case "medium":
		prefix = "[!]"
	}
	logCh <- fmt.Sprintf("%s %s: %s — %d perms (critical:%d high:%d medium:%d low:%d) [%s]",
		prefix, resType, name, total, len(critical), len(high), len(medium), len(low), strings.ToUpper(risk))

	if len(critical) > 0 {
		for _, p := range critical {
			logCh <- fmt.Sprintf("      CRITICAL: %s", p)
		}
	}
	if len(high) > 0 {
		for _, p := range high {
			logCh <- fmt.Sprintf("      HIGH: %s", p)
		}
	}
}
