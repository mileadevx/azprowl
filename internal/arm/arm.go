// Package arm wraps the Azure Resource Manager management-plane API.
// All ARM HTTP calls share Get() so callers can build their own URLs against
// arm.Base and the per-RP api-version constants.
package arm

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Endpoint base + commonly used api-versions. Domain-specific api-versions
// (Storage, LogicApps, etc.) live in those packages.
const (
	Base        = "https://management.azure.com"
	SubAPI      = "2022-12-01"
	VaultAPI    = "2023-07-01"
	PermAPI     = "2022-04-01"
	ResourceAPI = "2021-04-01"
)

// Subscription represents an Azure subscription.
type Subscription struct {
	SubscriptionID string `json:"subscriptionId"`
	DisplayName    string `json:"displayName"`
	TenantID       string `json:"tenantId"`
	State          string `json:"state"`
}

type subscriptionList struct {
	Value    []Subscription `json:"value"`
	NextLink string         `json:"nextLink"`
}

// GetSubscription returns the first enabled subscription visible to the token.
func GetSubscription(armToken string) (Subscription, error) {
	uri := fmt.Sprintf("%s/subscriptions?api-version=%s", Base, SubAPI)
	var list subscriptionList
	if err := Get(armToken, uri, &list); err != nil {
		return Subscription{}, err
	}
	for _, s := range list.Value {
		if strings.EqualFold(s.State, "Enabled") {
			return s, nil
		}
	}
	if len(list.Value) > 0 {
		return list.Value[0], nil
	}
	return Subscription{}, fmt.Errorf("no subscriptions found")
}

// ListAllSubscriptions returns every subscription visible to the token.
func ListAllSubscriptions(armToken string) ([]Subscription, error) {
	uri := fmt.Sprintf("%s/subscriptions?api-version=%s", Base, SubAPI)
	var all []Subscription
	for uri != "" {
		var page subscriptionList
		if err := Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// VaultProperties holds Key Vault resource properties.
type VaultProperties struct {
	VaultURI              string `json:"vaultUri"`
	EnableSoftDelete      *bool  `json:"enableSoftDelete"`
	EnablePurgeProtection *bool  `json:"enablePurgeProtection"`
}

// Vault represents a Key Vault ARM resource.
type Vault struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Location   string          `json:"location"`
	Properties VaultProperties `json:"properties"`
}

type vaultList struct {
	Value    []Vault `json:"value"`
	NextLink string  `json:"nextLink"`
}

// ListVaults returns all Key Vaults in the subscription, or just the named one.
func ListVaults(armToken, subID, vaultNameFilter string) ([]Vault, error) {
	vaults, err := listAllVaults(armToken, subID)
	if err != nil {
		return nil, err
	}
	if vaultNameFilter == "" {
		return vaults, nil
	}
	for _, v := range vaults {
		if strings.EqualFold(v.Name, vaultNameFilter) {
			return []Vault{v}, nil
		}
	}
	return nil, fmt.Errorf("vault %q not found in subscription", vaultNameFilter)
}

func listAllVaults(armToken, subID string) ([]Vault, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/providers/Microsoft.KeyVault/vaults?api-version=%s",
		Base, subID, VaultAPI)
	var all []Vault
	for uri != "" {
		var page vaultList
		if err := Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// ResourceGroupFromID extracts the resource group name from an ARM resource ID.
func ResourceGroupFromID(id string) string {
	parts := strings.Split(id, "/")
	for i, p := range parts {
		if strings.EqualFold(p, "resourceGroups") && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

// BoolStr returns "true"/"false" from a *bool, or "N/A" if nil.
func BoolStr(b *bool) string {
	if b == nil {
		return "N/A"
	}
	if *b {
		return "true"
	}
	return "false"
}

// Permission represents a set of RBAC permission actions on a resource.
type Permission struct {
	Actions        []string `json:"actions"`
	NotActions     []string `json:"notActions"`
	DataActions    []string `json:"dataActions"`
	NotDataActions []string `json:"notDataActions"`
}

type permissionList struct {
	Value []Permission `json:"value"`
}

// GetRBACPermissions returns the effective RBAC permissions for the vault.
func GetRBACPermissions(armToken, subID, resourceGroup, vaultName string) ([]Permission, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.KeyVault/vaults/%s"+
			"/providers/Microsoft.Authorization/permissions?api-version=%s",
		Base, subID, resourceGroup, vaultName, PermAPI)

	var list permissionList
	if err := Get(armToken, uri, &list); err != nil {
		return nil, err
	}
	return list.Value, nil
}

// GetStorageRBACPermissions returns effective permissions on a storage account.
func GetStorageRBACPermissions(armToken, subID, resourceGroup, accountName string) ([]Permission, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Storage/storageAccounts/%s"+
			"/providers/Microsoft.Authorization/permissions?api-version=%s",
		Base, subID, resourceGroup, accountName, PermAPI)
	var list permissionList
	if err := Get(armToken, uri, &list); err != nil {
		return nil, err
	}
	return list.Value, nil
}

// GetPermissions fetches the effective permissions on any ARM resource by ID.
// Returns (nil, nil) on HTTP 403 — caller treats missing IAM read access as
// "no observable permissions" rather than an error.
func GetPermissions(armToken, resourceID string) ([]Permission, error) {
	uri := fmt.Sprintf("%s%s/providers/Microsoft.Authorization/permissions?api-version=%s",
		Base, resourceID, PermAPI)

	var list permissionList
	if err := Get(armToken, uri, &list); err != nil {
		if strings.Contains(err.Error(), "HTTP 403") {
			return nil, nil
		}
		return nil, err
	}
	return list.Value, nil
}

type armResource struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Location string `json:"location"`
}

// Resource represents an ARM resource discovered via list.
type Resource = armResource

type armResourceList struct {
	Value    []armResource `json:"value"`
	NextLink string        `json:"nextLink"`
}

// ListResources returns all ARM resources in a subscription, capped at 30 pages
// to avoid unbounded enumeration on huge tenants.
func ListResources(armToken, subID string) ([]Resource, error) {
	uri := fmt.Sprintf("%s/subscriptions/%s/resources?api-version=%s",
		Base, subID, ResourceAPI)
	var all []armResource
	pages := 0
	for uri != "" && pages <= 30 {
		var page armResourceList
		if err := Get(armToken, uri, &page); err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
		pages++
	}
	return all, nil
}

// Get performs an authenticated GET against an ARM URL and decodes the JSON
// response into out.
func Get(token, uri string, out interface{}) error {
	req, err := http.NewRequest(http.MethodGet, uri, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return json.Unmarshal(body, out)
}
