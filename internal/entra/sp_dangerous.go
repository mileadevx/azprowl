package entra

import (
	"fmt"
	"net/url"
)

// SPAppRoleGrant is one record of an SP that has been granted an
// application-permission role on a resource (we filter to Microsoft Graph).
// Each grant means: principal (a Service Principal) holds appRole (a dangerous
// permission identifier) against resource (Microsoft Graph). When the appRole
// is one of DANGEROUS_APP_PERMS, the principal SP is effectively a shadow
// admin: anyone who owns it or rotates its credentials inherits the perms.
type SPAppRoleGrant struct {
	ID                   string `json:"id"`
	PrincipalID          string `json:"principalId"`
	PrincipalDisplayName string `json:"principalDisplayName"`
	PrincipalType        string `json:"principalType"`
	ResourceID           string `json:"resourceId"`
	ResourceDisplayName  string `json:"resourceDisplayName"`
	AppRoleID            string `json:"appRoleId"`
}

type spAppRoleGrantPage struct {
	Value    []SPAppRoleGrant `json:"value"`
	NextLink string           `json:"@odata.nextLink"`
}

// findMSGraphSP returns the object id of the Microsoft Graph service
// principal in this tenant. Every tenant has exactly one — appId
// 00000003-0000-0000-c000-000000000000. The $filter value must be URL-
// encoded (spaces + single quotes are not URL-safe); the prior unencoded
// version was rejected by an upstream gateway with a non-Graph 400 HTML
// response.
func findMSGraphSP(accessToken string) (string, error) {
	filter := "appId eq '00000003-0000-0000-c000-000000000000'"
	endpoint := base + "/servicePrincipals?$filter=" + url.QueryEscape(filter) + "&$select=id&$top=1"
	var page spAppRoleGrantPage
	_, err := get(accessToken, endpoint, &page)
	if err != nil {
		return "", fmt.Errorf("locate Microsoft Graph SP: %w", err)
	}
	if len(page.Value) == 0 {
		return "", fmt.Errorf("Microsoft Graph SP not present in tenant")
	}
	return page.Value[0].ID, nil
}

// ListGraphAppRoleGrants returns every appRoleAssignment where the resource is
// the Microsoft Graph SP. Each entry tells us "this principal (SP) was granted
// this app role on Microsoft Graph". The UI filters by appRoleId against the
// DANGEROUS_APP_PERMS dictionary to derive which SPs are shadow admins.
func ListGraphAppRoleGrants(accessToken string) ([]SPAppRoleGrant, error) {
	graphSPID, err := findMSGraphSP(accessToken)
	if err != nil {
		return nil, err
	}
	url := base + "/servicePrincipals/" + graphSPID + "/appRoleAssignedTo?$top=999"
	var all []SPAppRoleGrant
	for url != "" {
		var page spAppRoleGrantPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}
