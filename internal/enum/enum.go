// Package enum enumerates all Azure subscriptions and resources, classifies
// per-resource permissions into critical/high/medium/low risk, and detects
// Owner/Admin access.
package enum

import (
	"fmt"
	"strings"

	"azprowl/internal/arm"
	"azprowl/internal/auth"
	"azprowl/internal/sse"
)

// Config holds all parameters for an Azure Enumeration run.
type Config struct {
	RefreshToken string
	ClientID     string
	TenantID     string
}

// Resource represents a single Azure resource with its computed permissions
// and risk classification.
type Resource struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Permissions   []string `json:"permissions"`
	RiskLevel     string   `json:"riskLevel"`
	IsAdmin       bool     `json:"isAdmin"`
	CriticalPerms []string `json:"criticalPerms,omitempty"`
	HighPerms     []string `json:"highPerms,omitempty"`
	MediumPerms   []string `json:"mediumPerms,omitempty"`
}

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
// Only Key Vault and Storage resources can reach critical; all others cap at high.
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

// Run orchestrates Azure resource enumeration end-to-end.
func Run(cfg Config, logCh chan<- string) {

	sse.Banner(logCh, "PHASE 1 — TOKEN ACQUISITION")

	sse.Info(logCh, "Requesting ARM access token (management.azure.com)...")
	armToken, _, _, err := auth.Exchange(
		cfg.TenantID, cfg.ClientID, cfg.RefreshToken,
		"https://management.azure.com/.default",
	)
	if err != nil {
		sse.Fail(logCh, "ARM token failed: %v", err)
		return
	}
	sse.OK(logCh, "ARM token acquired. Preview: %s", auth.Preview(armToken))

	sse.Banner(logCh, "PHASE 2 — SUBSCRIPTION DISCOVERY")

	sse.Info(logCh, "Enumerating all subscriptions...")
	subs, err := arm.ListAllSubscriptions(armToken)
	if err != nil {
		sse.Fail(logCh, "Subscription discovery failed: %v", err)
		return
	}
	if len(subs) == 0 {
		sse.Warn(logCh, "No subscriptions found.")
		return
	}
	sse.OK(logCh, "Found %d subscription(s):", len(subs))
	for _, s := range subs {
		logCh <- fmt.Sprintf("    %s (%s) [%s]", s.DisplayName, s.SubscriptionID, s.State)
	}

	var allResults []Resource

	for _, sub := range subs {
		if !strings.EqualFold(sub.State, "Enabled") {
			sse.Warn(logCh, "Skipping disabled subscription: %s", sub.DisplayName)
			continue
		}

		logCh <- ""
		logCh <- strings.Repeat("=", 63)
		logCh <- fmt.Sprintf("  SUBSCRIPTION: %s (%s)", sub.DisplayName, sub.SubscriptionID)
		logCh <- strings.Repeat("=", 63)

		sse.Banner(logCh, "PHASE 3 — SUBSCRIPTION PERMISSIONS: "+sub.DisplayName)

		subResourceID := fmt.Sprintf("/subscriptions/%s", sub.SubscriptionID)
		subPerms, err := getPermissions(armToken, subResourceID)
		if err != nil {
			sse.Fail(logCh, "Subscription permission check failed: %v", err)
		} else if len(subPerms) > 0 {
			isAdmin := IsAdminAccess(subPerms)
			critical, high, medium, low := AnalyzePermissions(subPerms)
			risk := overallRisk(critical, high, medium, "subscription")

			res := Resource{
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
				sse.Info(logCh, "Skipping resource enumeration — full admin on this subscription.")
				continue
			}

			logPermSummary(logCh, "Subscription", sub.DisplayName, risk, critical, high, medium, low)
		} else {
			sse.Info(logCh, "No permissions on subscription (may lack IAM read access).")
		}

		sse.Banner(logCh, "PHASE 4 — RESOURCE ENUMERATION: "+sub.DisplayName)

		sse.Info(logCh, "Listing resources...")
		resources, err := arm.ListResources(armToken, sub.SubscriptionID)
		if err != nil {
			sse.Fail(logCh, "Resource listing failed: %v", err)
			continue
		}
		if len(resources) == 0 {
			sse.Warn(logCh, "No resources found in subscription.")
			continue
		}
		sse.OK(logCh, "Found %d resource(s). Checking permissions...", len(resources))

		sse.Banner(logCh, "PHASE 5 — PERMISSION ANALYSIS: "+sub.DisplayName)

		for i, res := range resources {
			perms, err := getPermissions(armToken, res.ID)
			if err != nil {
				sse.Fail(logCh, "[%d/%d] %s — permission check failed: %v", i+1, len(resources), res.Name, err)
				continue
			}
			if len(perms) == 0 {
				continue
			}

			isAdmin := IsAdminAccess(perms)
			critical, high, medium, low := AnalyzePermissions(perms)
			risk := overallRisk(critical, high, medium, res.Type)

			er := Resource{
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

	sse.Banner(logCh, "PHASE 6 — SUMMARY")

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

	sse.OK(logCh, "Enumeration complete. %d resources analyzed.", len(allResults))
	logCh <- fmt.Sprintf("    Critical : %d", nCritical)
	logCh <- fmt.Sprintf("    High     : %d", nHigh)
	logCh <- fmt.Sprintf("    Medium   : %d", nMedium)
	logCh <- fmt.Sprintf("    Low      : %d", nLow)
	if nAdmin > 0 {
		logCh <- fmt.Sprintf("    Admin    : %d resource(s) with Owner/Admin access", nAdmin)
	}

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

// getPermissions wraps arm.GetPermissions to flatten unique perms into a slice.
func getPermissions(armToken, resourceID string) ([]string, error) {
	blocks, err := arm.GetPermissions(armToken, resourceID)
	if err != nil {
		return nil, err
	}
	perms := make(map[string]bool)
	for _, block := range blocks {
		notActions := make(map[string]bool, len(block.NotActions))
		for _, a := range block.NotActions {
			notActions[a] = true
		}
		notDataActions := make(map[string]bool, len(block.NotDataActions))
		for _, a := range block.NotDataActions {
			notDataActions[a] = true
		}
		for _, a := range block.Actions {
			if !notActions[a] {
				perms[a] = true
			}
		}
		for _, a := range block.DataActions {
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
