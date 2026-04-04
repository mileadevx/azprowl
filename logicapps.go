package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
)

const armLogicAppsAPI = "2019-05-01"

// ── Logic App Types ───────────────────────────────────────────────────────────

// LogicAppProperties holds the nested properties of a Logic App.
type LogicAppProperties struct {
	State            string `json:"state"`
	CreatedTime      string `json:"createdTime"`
	ChangedTime      string `json:"changedTime"`
	AccessEndpoint   string `json:"accessEndpoint"`
	ProvisioningState string `json:"provisioningState"`
}

// LogicApp represents an Azure Logic App workflow.
type LogicApp struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Type       string             `json:"type"`
	Location   string             `json:"location"`
	Properties LogicAppProperties `json:"properties"`
}

type logicAppList struct {
	Value    []LogicApp `json:"value"`
	NextLink string     `json:"nextLink"`
}

// ── Run Types ─────────────────────────────────────────────────────────────────

// RunTrigger holds trigger information from a workflow run.
type RunTrigger struct {
	Name      string `json:"name"`
	StartTime string `json:"startTime"`
	EndTime   string `json:"endTime"`
	Status    string `json:"status"`
	Code      string `json:"code"`
}

// RunProperties holds the nested properties of a Logic App run.
type RunProperties struct {
	Status    string     `json:"status"`
	StartTime string     `json:"startTime"`
	EndTime   string     `json:"endTime"`
	Trigger   RunTrigger `json:"trigger"`
}

// LogicAppRun represents a single run of a Logic App.
type LogicAppRun struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Type       string        `json:"type"`
	Properties RunProperties `json:"properties"`
}

type logicAppRunList struct {
	Value    []LogicAppRun `json:"value"`
	NextLink string        `json:"nextLink"`
}

// ── Action Types ──────────────────────────────────────────────────────────────

// ContentLink holds a SAS-signed URI for action inputs/outputs.
type ContentLink struct {
	URI         string `json:"uri"`
	ContentSize int64  `json:"contentSize"`
}

// ActionProperties holds the nested properties of a run action.
type ActionProperties struct {
	Status      string      `json:"status"`
	StartTime   string      `json:"startTime"`
	EndTime     string      `json:"endTime"`
	Code        string      `json:"code"`
	InputsLink  ContentLink `json:"inputsLink"`
	OutputsLink ContentLink `json:"outputsLink"`
}

// LogicAppAction represents a single action (step) in a run.
type LogicAppAction struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Type       string           `json:"type"`
	Properties ActionProperties `json:"properties"`
}

type logicAppActionList struct {
	Value    []LogicAppAction `json:"value"`
	NextLink string           `json:"nextLink"`
}

// ── API Functions ─────────────────────────────────────────────────────────────

// ListLogicApps returns all Logic Apps in the given subscription.
func ListLogicApps(armToken, subID string) ([]LogicApp, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/providers/Microsoft.Logic/workflows?api-version=%s",
		armBase, subID, armLogicAppsAPI)

	var all []LogicApp
	for uri != "" {
		var page logicAppList
		if err := armGet(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// ListLogicAppRuns returns the most recent runs for a Logic App.
// resourceID is the full ARM resource ID of the workflow.
func ListLogicAppRuns(armToken, resourceID string, top int) ([]LogicAppRun, error) {
	if top <= 0 {
		top = 25
	}
	uri := fmt.Sprintf("%s%s/runs?api-version=%s&$top=%d",
		armBase, resourceID, armLogicAppsAPI, top)

	var all []LogicAppRun
	for uri != "" {
		var page logicAppRunList
		if err := armGet(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
		// Respect $top limit — stop after first page.
		if len(all) >= top {
			break
		}
	}
	return all, nil
}

// ListRunActions returns all actions (steps) for a given workflow run.
// runResourceID is the full ARM resource ID of the run.
func ListRunActions(armToken, runResourceID string) ([]LogicAppAction, error) {
	uri := fmt.Sprintf("%s%s/actions?api-version=%s",
		armBase, runResourceID, armLogicAppsAPI)

	var all []LogicAppAction
	for uri != "" {
		var page logicAppActionList
		if err := armGet(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// FetchContentLink downloads the raw content from a SAS-signed inputsLink or
// outputsLink URI. These URIs are pre-signed and do not need a Bearer token.
// Returns the content as a string. Skips if the content is larger than 1 MB.
func FetchContentLink(linkURL string) (string, error) {
	if linkURL == "" {
		return "", nil
	}

	resp, err := http.Get(linkURL) //nolint:gosec // intentional — SAS-signed URL from Azure
	if err != nil {
		return "", fmt.Errorf("fetching content link: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("content link HTTP %d", resp.StatusCode)
	}

	// Skip very large payloads to avoid UI freezes.
	const maxSize = 1 << 20 // 1 MB
	limited := io.LimitReader(resp.Body, maxSize+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", fmt.Errorf("reading content link: %w", err)
	}
	if len(data) > maxSize {
		return "(content too large — exceeds 1 MB limit)", nil
	}

	// Try to pretty-print if it's JSON.
	var js json.RawMessage
	if json.Unmarshal(data, &js) == nil {
		pretty, err := json.MarshalIndent(js, "", "  ")
		if err == nil {
			return string(pretty), nil
		}
	}
	return string(data), nil
}

// ── Sensitive Data Scanner ────────────────────────────────────────────────────

// SensitiveFinding represents a sensitive value found in action I/O.
type SensitiveFinding struct {
	Type    string `json:"type"`
	Key     string `json:"key"`
	Value   string `json:"value"`
	Context string `json:"context"`
}

var sensitivePatterns = []struct {
	typeName string
	pattern  *regexp.Regexp
	keyGroup int
	valGroup int
}{
	{
		typeName: "API Key",
		pattern:  regexp.MustCompile(`(?i)(api[_\-]?key|apikey|x-api-key|ocp-apim-subscription-key|subscription[_\-]?key)\s*[":=]+\s*"?([^\s"',}{)\]]{8,})`),
		keyGroup: 1, valGroup: 2,
	},
	{
		typeName: "Password / Secret",
		pattern:  regexp.MustCompile(`(?i)(password|passwd|pwd|secret|client[_\-]?secret|shared[_\-]?key|access[_\-]?key|account[_\-]?key)\s*[":=]+\s*"?([^\s"',}{)\]]{4,})`),
		keyGroup: 1, valGroup: 2,
	},
	{
		typeName: "Tenant ID",
		pattern:  regexp.MustCompile(`(?i)(tenant[_\-]?id|tenantId)\s*[":=]+\s*"?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`),
		keyGroup: 1, valGroup: 2,
	},
	{
		typeName: "App / Client ID",
		pattern:  regexp.MustCompile(`(?i)(app[_\-]?id|client[_\-]?id|application[_\-]?id|appId|clientId)\s*[":=]+\s*"?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`),
		keyGroup: 1, valGroup: 2,
	},
	{
		typeName: "Username / Email",
		pattern:  regexp.MustCompile(`(?i)(username|user[_\-]?name|email|mail|upn|userPrincipalName|login)\s*[":=]+\s*"?([^\s"',}{)\]]+@[^\s"',}{)\]]+)`),
		keyGroup: 1, valGroup: 2,
	},
	{
		typeName: "Bearer Token",
		pattern:  regexp.MustCompile(`(?i)(bearer)\s+([A-Za-z0-9\-._~+/]{20,}=*)`),
		keyGroup: 1, valGroup: 2,
	},
	{
		typeName: "Connection String",
		pattern:  regexp.MustCompile(`(?i)(Server|Data Source|AccountKey|SharedAccessKey|AccountName)\s*=\s*([^;"'\s]{6,})`),
		keyGroup: 1, valGroup: 2,
	},
}

// ScanForSensitiveData scans a content string for sensitive values.
func ScanForSensitiveData(content string) []SensitiveFinding {
	if content == "" {
		return nil
	}
	var findings []SensitiveFinding
	seen := make(map[string]bool)

	for _, sp := range sensitivePatterns {
		matches := sp.pattern.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			if len(m) <= sp.valGroup {
				continue
			}
			key := m[sp.keyGroup]
			val := m[sp.valGroup]
			dedup := sp.typeName + ":" + val
			if seen[dedup] {
				continue
			}
			seen[dedup] = true

			// Get surrounding context (up to 60 chars around the match).
			idx := strings.Index(content, m[0])
			ctxStart := idx - 30
			if ctxStart < 0 {
				ctxStart = 0
			}
			ctxEnd := idx + len(m[0]) + 30
			if ctxEnd > len(content) {
				ctxEnd = len(content)
			}
			context := content[ctxStart:ctxEnd]

			findings = append(findings, SensitiveFinding{
				Type:    sp.typeName,
				Key:     key,
				Value:   val,
				Context: context,
			})
		}
	}
	return findings
}

// ── Portal URLs ───────────────────────────────────────────────────────────────

// LogicAppDesignerURL returns the Azure Portal URL to edit a Logic App.
func LogicAppDesignerURL(resourceID string) string {
	return "https://portal.azure.com/#@/resource" + resourceID + "/designer"
}

// LogicAppRunHistoryURL returns the Azure Portal URL for run history.
func LogicAppRunHistoryURL(resourceID string) string {
	return "https://portal.azure.com/#@/resource" + resourceID + "/runs"
}
