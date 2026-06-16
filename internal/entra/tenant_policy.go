package entra

// TenantPolicy is a flattened summary of the tenant's authorization /
// invitation / external-collaboration posture. Pulled from
// /policies/authorizationPolicy — the single most concentrated source of
// "what can a low-priv user do here" intel.
type TenantPolicy struct {
	ID                                        string                `json:"id"`
	DisplayName                               string                `json:"displayName"`
	Description                               string                `json:"description"`
	AllowInvitesFrom                          string                `json:"allowInvitesFrom"`
	AllowedToSignUpEmailBasedSubscriptions    *bool                 `json:"allowedToSignUpEmailBasedSubscriptions"`
	AllowedToUseSSPR                          *bool                 `json:"allowedToUseSSPR"`
	AllowEmailVerifiedUsersToJoinOrganization *bool                 `json:"allowEmailVerifiedUsersToJoinOrganization"`
	BlockMsolPowerShell                       *bool                 `json:"blockMsolPowerShell"`
	DefaultUserRolePermissions                *DefaultUserRolePerms `json:"defaultUserRolePermissions"`
	GuestUserRoleID                           string                `json:"guestUserRoleId"`
}

// DefaultUserRolePerms is the "what can a default Member user do" bitmap
// embedded in the authorization policy. Each true = a privesc / recon
// vector exposed to every user in the tenant.
type DefaultUserRolePerms struct {
	AllowedToCreateApps                      *bool    `json:"allowedToCreateApps"`
	AllowedToCreateSecurityGroups            *bool    `json:"allowedToCreateSecurityGroups"`
	AllowedToCreateTenants                   *bool    `json:"allowedToCreateTenants"`
	AllowedToReadOtherUsers                  *bool    `json:"allowedToReadOtherUsers"`
	AllowedToReadBitlockerKeysForOwnedDevice *bool    `json:"allowedToReadBitlockerKeysForOwnedDevice"`
	PermissionGrantPoliciesAssigned          []string `json:"permissionGrantPoliciesAssigned"`
}

// GetTenantPolicy fetches the single authorizationPolicy object. Returns
// the unwrapped struct — Graph doesn't paginate this endpoint, it's a
// single tenant-scoped document.
func GetTenantPolicy(accessToken string) (TenantPolicy, error) {
	url := base + "/policies/authorizationPolicy"
	var p TenantPolicy
	_, err := get(accessToken, url, &p)
	return p, err
}
