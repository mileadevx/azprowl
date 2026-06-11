// Package entra enumerates the directory objects most useful to a red-team
// reconnaissance pass: users, service principals, groups, and activated
// directory roles plus their members. All data comes from Microsoft Graph v1.0.
//
// This package is intentionally barebones — match the style of internal/graph.
// No caching, no jitter, no batching, just paginate-and-return.
package entra

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const base = "https://graph.microsoft.com/v1.0"

// get fetches a single Graph page and unmarshals it into out. Returns the
// @odata.nextLink so callers can drive pagination.
func get(accessToken, url string, out interface{}) (nextLink string, err error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("graph request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("graph error %d: %s", resp.StatusCode, string(body))
	}

	var paging struct {
		NextLink string `json:"@odata.nextLink"`
	}
	_ = json.Unmarshal(body, &paging)

	if err := json.Unmarshal(body, out); err != nil {
		return "", fmt.Errorf("unmarshal response: %w", err)
	}
	return paging.NextLink, nil
}

// ── Users ─────────────────────────────────────────────────────────────────────

// SignInActivity carries Entra's last-sign-in timestamps (interactive + non-
// interactive). Requires the AuditLog.Read.All scope and a P1/P2 licensed
// tenant — Graph returns null otherwise.
type SignInActivity struct {
	LastSignInDateTime               string `json:"lastSignInDateTime"`
	LastNonInteractiveSignInDateTime string `json:"lastNonInteractiveSignInDateTime"`
}

// User is an Entra ID user account. UserType in particular ("Member"/"Guest")
// is high-signal for a recon pass.
type User struct {
	ID                     string          `json:"id"`
	DisplayName            string          `json:"displayName"`
	UserPrincipalName      string          `json:"userPrincipalName"`
	UserType               string          `json:"userType"`
	JobTitle               string          `json:"jobTitle"`
	Department             string          `json:"department"`
	Mail                   string          `json:"mail"`
	AccountEnabled         *bool           `json:"accountEnabled"`
	OnPremisesSyncEnabled  *bool           `json:"onPremisesSyncEnabled"`
	CreatedDateTime        string          `json:"createdDateTime"`
	SignInActivity         *SignInActivity `json:"signInActivity"`
}

type userPage struct {
	Value    []User `json:"value"`
	NextLink string `json:"@odata.nextLink"`
}

// ListUsers enumerates all users in the tenant.
//
// signInActivity is selected up front because it carries the "is this account
// dormant?" signal that the UI risk-colorization depends on. The catch: that
// field requires both AuditLog.Read.All *and* an Entra ID P1/P2 licensed
// tenant *and* a role permitted to read sign-in activity. Tenants without P1
// (lots of small / dev / test tenants) reject the entire request with
// "Authentication_RequestFromUnsupportedUserRole" rather than just returning
// null in the field — so we transparently retry without signInActivity on
// that one error code. The other 10 columns still populate; the dormancy
// indicator just goes dark for that tenant.
func ListUsers(accessToken string) ([]User, error) {
	const fullSelect = "id,displayName,userPrincipalName,userType,jobTitle,department,mail,accountEnabled,onPremisesSyncEnabled,createdDateTime,signInActivity"
	const slimSelect = "id,displayName,userPrincipalName,userType,jobTitle,department,mail,accountEnabled,onPremisesSyncEnabled,createdDateTime"

	all, err := listUsersWithSelect(accessToken, fullSelect)
	if err == nil {
		return all, nil
	}
	if strings.Contains(err.Error(), "Authentication_RequestFromUnsupportedUserRole") {
		return listUsersWithSelect(accessToken, slimSelect)
	}
	return all, err
}

func listUsersWithSelect(accessToken, sel string) ([]User, error) {
	url := base + "/users?$select=" + sel + "&$top=999"
	var all []User
	for url != "" {
		var page userPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}

// ── Service Principals ────────────────────────────────────────────────────────

// ServicePrincipal is an Entra ID service principal.
type ServicePrincipal struct {
	ID                     string   `json:"id"`
	AppID                  string   `json:"appId"`
	DisplayName            string   `json:"displayName"`
	ServicePrincipalType   string   `json:"servicePrincipalType"`
	AccountEnabled         *bool    `json:"accountEnabled"`
	AppOwnerOrganizationID string   `json:"appOwnerOrganizationId"`
	SignInAudience         string   `json:"signInAudience"`
	ReplyUrls              []string `json:"replyUrls"`
	Tags                   []string `json:"tags"`
	CreatedDateTime        string   `json:"createdDateTime"`
}

type spPage struct {
	Value    []ServicePrincipal `json:"value"`
	NextLink string             `json:"@odata.nextLink"`
}

// ListServicePrincipals enumerates all service principals in the tenant.
func ListServicePrincipals(accessToken string) ([]ServicePrincipal, error) {
	url := base + "/servicePrincipals?$select=id,appId,displayName,servicePrincipalType,accountEnabled,appOwnerOrganizationId,signInAudience,replyUrls,tags,createdDateTime&$top=999"
	var all []ServicePrincipal
	for url != "" {
		var page spPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}

// ── Groups ────────────────────────────────────────────────────────────────────

// Group is an Entra ID group. GroupTypes containing "Unified" → M365 group,
// "DynamicMembership" → dynamic group (rule-driven). MembershipRule is the
// expression that auto-assigns members and is the high-signal column for
// privesc analysis.
type Group struct {
	ID                    string   `json:"id"`
	DisplayName           string   `json:"displayName"`
	Description           string   `json:"description"`
	Mail                  string   `json:"mail"`
	MailEnabled           *bool    `json:"mailEnabled"`
	SecurityEnabled       *bool    `json:"securityEnabled"`
	GroupTypes            []string `json:"groupTypes"`
	MembershipRule        string   `json:"membershipRule"`
	Visibility            string   `json:"visibility"`
	OnPremisesSyncEnabled *bool    `json:"onPremisesSyncEnabled"`
	CreatedDateTime       string   `json:"createdDateTime"`
}

type groupPage struct {
	Value    []Group `json:"value"`
	NextLink string  `json:"@odata.nextLink"`
}

// ListGroups enumerates all groups in the tenant.
func ListGroups(accessToken string) ([]Group, error) {
	url := base + "/groups?$select=id,displayName,description,mail,mailEnabled,securityEnabled,groupTypes,membershipRule,visibility,onPremisesSyncEnabled,createdDateTime&$top=999"
	var all []Group
	for url != "" {
		var page groupPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}

// ── Directory Roles + members ─────────────────────────────────────────────────

// DirectoryRole is an activated Entra ID directory role (e.g. Global Admin).
// Only roles that have at least one member assigned are returned by
// /directoryRoles. Members are populated by ListDirectoryRolesWithMembers.
type DirectoryRole struct {
	ID             string       `json:"id"`
	DisplayName    string       `json:"displayName"`
	Description    string       `json:"description"`
	RoleTemplateID string       `json:"roleTemplateId"`
	Members        []RoleMember `json:"members"`
}

// RoleMember is a single member of a directory role. The @odata.type tells you
// whether it's a #microsoft.graph.user, #microsoft.graph.servicePrincipal, or
// #microsoft.graph.group.
type RoleMember struct {
	ODataType         string `json:"@odata.type"`
	ID                string `json:"id"`
	DisplayName       string `json:"displayName"`
	UserPrincipalName string `json:"userPrincipalName"`
	AppID             string `json:"appId"`
}

type rolePage struct {
	Value    []DirectoryRole `json:"value"`
	NextLink string          `json:"@odata.nextLink"`
}

type memberPage struct {
	Value    []RoleMember `json:"value"`
	NextLink string       `json:"@odata.nextLink"`
}

// ListDirectoryRoles enumerates all activated directory roles in the tenant
// and fetches each role's member list.
func ListDirectoryRoles(accessToken string) ([]DirectoryRole, error) {
	rolesURL := base + "/directoryRoles?$select=id,displayName,description,roleTemplateId"
	var roles []DirectoryRole
	for rolesURL != "" {
		var page rolePage
		next, err := get(accessToken, rolesURL, &page)
		if err != nil {
			return roles, err
		}
		roles = append(roles, page.Value...)
		rolesURL = next
	}

	for i := range roles {
		members, err := listRoleMembers(accessToken, roles[i].ID)
		if err != nil {
			// Don't abort the whole enumeration if one role's members can't be
			// listed (Privileged Authentication Admin can require extra perms).
			roles[i].Members = nil
			continue
		}
		roles[i].Members = members
	}
	return roles, nil
}

func listRoleMembers(accessToken, roleID string) ([]RoleMember, error) {
	membersURL := fmt.Sprintf("%s/directoryRoles/%s/members?$select=id,displayName,userPrincipalName,appId",
		base, url.PathEscape(roleID))
	var all []RoleMember
	for membersURL != "" {
		var page memberPage
		next, err := get(accessToken, membersURL, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		membersURL = next
	}
	return all, nil
}
