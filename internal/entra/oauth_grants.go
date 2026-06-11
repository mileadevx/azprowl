package entra

// OAuth2Grant is a delegated-permission consent stamped by a user (or admin).
// Each grant lets one client app call one resource (usually Graph or a
// downstream API) on behalf of one principal — or every principal in the
// tenant when ConsentType is "AllPrincipals". AllPrincipals grants of
// dangerous scopes are pure attack-path candy: every user gets the surface.
type OAuth2Grant struct {
	ID          string `json:"id"`
	ClientID    string `json:"clientId"`
	ConsentType string `json:"consentType"`
	PrincipalID string `json:"principalId"`
	ResourceID  string `json:"resourceId"`
	Scope       string `json:"scope"`
}

type oauthGrantPage struct {
	Value    []OAuth2Grant `json:"value"`
	NextLink string        `json:"@odata.nextLink"`
}

// ListOAuth2Grants enumerates every delegated permission grant in the tenant.
func ListOAuth2Grants(accessToken string) ([]OAuth2Grant, error) {
	url := base + "/oauth2PermissionGrants?$top=999"
	var all []OAuth2Grant
	for url != "" {
		var page oauthGrantPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}
