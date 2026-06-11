package entra

// AdminUnit is an Entra ID administrative unit. Used to scope role
// assignments to a subset of users/groups — a privesc primitive when
// scoped admins exist that operators can't see on the global /directoryRoles
// list.
type AdminUnit struct {
	ID                            string `json:"id"`
	DisplayName                   string `json:"displayName"`
	Description                   string `json:"description"`
	Visibility                    string `json:"visibility"`
	MembershipType                string `json:"membershipType"`
	MembershipRule                string `json:"membershipRule"`
	MembershipRuleProcessingState string `json:"membershipRuleProcessingState"`
	IsMemberManagementRestricted  *bool  `json:"isMemberManagementRestricted"`
}

type adminUnitPage struct {
	Value    []AdminUnit `json:"value"`
	NextLink string      `json:"@odata.nextLink"`
}

// ListAdminUnits enumerates every administrative unit in the tenant.
func ListAdminUnits(accessToken string) ([]AdminUnit, error) {
	url := base + "/directory/administrativeUnits?$select=id,displayName,description,visibility,membershipType,membershipRule,membershipRuleProcessingState,isMemberManagementRestricted&$top=999"
	var all []AdminUnit
	for url != "" {
		var page adminUnitPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}
