// Package logicapps wraps the Azure Logic Apps (workflows) management API plus
// a small sensitive-data scanner over action inputs/outputs.
package logicapps

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"azprowl/internal/arm"
)

const apiVersion = "2019-05-01"

// LogicAppDefinition holds just the trigger map from a workflow definition.
// Logic App definitions are large; we only need the trigger types to flag
// public (HTTP/webhook) triggers for the severity bucket.
type LogicAppDefinition struct {
	Triggers map[string]struct {
		Type string `json:"type"`
		Kind string `json:"kind"`
	} `json:"triggers"`
}

// LogicAppProperties holds the nested properties of a Logic App.
type LogicAppProperties struct {
	State             string             `json:"state"`
	CreatedTime       string             `json:"createdTime"`
	ChangedTime       string             `json:"changedTime"`
	AccessEndpoint    string             `json:"accessEndpoint"`
	ProvisioningState string             `json:"provisioningState"`
	Definition        LogicAppDefinition `json:"definition"`
}

// LogicAppIdentity holds the workflow's managed identity assignment (if any).
// Identity-attached Logic Apps are a privesc surface — code paths in the
// workflow can mint tokens for the assigned identity.
type LogicAppIdentity struct {
	Type        string `json:"type"`
	PrincipalID string `json:"principalId"`
	TenantID    string `json:"tenantId"`
}

// LogicApp represents an Azure Logic App workflow.
type LogicApp struct {
	ID         string             `json:"id"`
	Name       string             `json:"name"`
	Type       string             `json:"type"`
	Location   string             `json:"location"`
	Identity   *LogicAppIdentity  `json:"identity,omitempty"`
	Properties LogicAppProperties `json:"properties"`
}

// PublicTriggerTypes flags trigger.type values that accept untrusted input
// (an HTTP request from anywhere on the internet, in the case of "Request" —
// "ApiConnectionWebhook" is the connector-fan-in flavor of the same).
var PublicTriggerTypes = map[string]bool{
	"Request":              true,
	"HttpWebhook":          true,
	"ApiConnectionWebhook": true,
	"Http":                 true, // outbound HTTP-as-trigger (uncommon but exists)
}

// TriggerNames returns the trigger type tokens declared on a workflow,
// sorted by appearance. Used by the UI severity buckets + Most Interesting
// surfacing.
func (la LogicApp) TriggerNames() []string {
	var out []string
	seen := map[string]bool{}
	for _, t := range la.Properties.Definition.Triggers {
		if t.Type == "" || seen[t.Type] {
			continue
		}
		seen[t.Type] = true
		out = append(out, t.Type)
	}
	return out
}

// HasPublicTrigger returns true when any declared trigger accepts external
// input (e.g. HTTP Request, webhook).
func (la LogicApp) HasPublicTrigger() bool {
	for _, t := range la.Properties.Definition.Triggers {
		if PublicTriggerTypes[t.Type] {
			return true
		}
	}
	return false
}

type logicAppList struct {
	Value    []LogicApp `json:"value"`
	NextLink string     `json:"nextLink"`
}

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

// Run represents a single run of a Logic App.
type Run struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Type       string        `json:"type"`
	Properties RunProperties `json:"properties"`
}

type logicAppRunList struct {
	Value    []Run  `json:"value"`
	NextLink string `json:"nextLink"`
}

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

// Action represents a single action (step) in a run.
type Action struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Type       string           `json:"type"`
	Properties ActionProperties `json:"properties"`
}

type actionList struct {
	Value    []Action `json:"value"`
	NextLink string   `json:"nextLink"`
}

// List returns all Logic Apps in the given subscription.
func List(armToken, subID string) ([]LogicApp, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/providers/Microsoft.Logic/workflows?api-version=%s",
		arm.Base, subID, apiVersion)

	var all []LogicApp
	for uri != "" {
		var page logicAppList
		if err := arm.Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// ListRuns returns the most recent runs for a Logic App.
func ListRuns(armToken, resourceID string, top int) ([]Run, error) {
	if top <= 0 {
		top = 25
	}
	uri := fmt.Sprintf("%s%s/runs?api-version=%s&$top=%d",
		arm.Base, resourceID, apiVersion, top)

	var all []Run
	for uri != "" {
		var page logicAppRunList
		if err := arm.Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
		if len(all) >= top {
			break
		}
	}
	return all, nil
}

// ListRunActions returns all actions (steps) for a given workflow run.
func ListRunActions(armToken, runResourceID string) ([]Action, error) {
	uri := fmt.Sprintf("%s%s/actions?api-version=%s",
		arm.Base, runResourceID, apiVersion)

	var all []Action
	for uri != "" {
		var page actionList
		if err := arm.Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// FetchContentLink downloads the raw content from a SAS-signed inputsLink or
// outputsLink URI. These URIs are pre-signed and do not need a Bearer token.
// Skips payloads larger than 1 MB.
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

	const maxSize = 1 << 20
	limited := io.LimitReader(resp.Body, maxSize+1)
	data, err := io.ReadAll(limited)
	if err != nil {
		return "", fmt.Errorf("reading content link: %w", err)
	}
	if len(data) > maxSize {
		return "(content too large — exceeds 1 MB limit)", nil
	}

	var js json.RawMessage
	if json.Unmarshal(data, &js) == nil {
		pretty, err := json.MarshalIndent(js, "", "  ")
		if err == nil {
			return string(pretty), nil
		}
	}
	return string(data), nil
}

// Finding represents a sensitive value found in action I/O.
type Finding struct {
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
func ScanForSensitiveData(content string) []Finding {
	if content == "" {
		return nil
	}
	var findings []Finding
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

			findings = append(findings, Finding{
				Type:    sp.typeName,
				Key:     key,
				Value:   val,
				Context: context,
			})
		}
	}
	return findings
}

// DesignerURL returns the Azure Portal URL to edit a Logic App.
func DesignerURL(resourceID string) string {
	return "https://portal.azure.com/#@/resource" + resourceID + "/designer"
}

// RunHistoryURL returns the Azure Portal URL for run history.
func RunHistoryURL(resourceID string) string {
	return "https://portal.azure.com/#@/resource" + resourceID + "/runs"
}
