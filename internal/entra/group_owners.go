package entra

import (
	"fmt"
	"net/url"
)

// GroupWithOwners pairs a group with its resolved owners. Used for the
// Group Owners tab — operator wants to see who can mint members or add
// credentials to each group without re-clicking through every group.
type GroupWithOwners struct {
	GroupID     string   `json:"groupId"`
	DisplayName string   `json:"displayName"`
	GroupTypes  []string `json:"groupTypes"`
	Owners      []Owner  `json:"owners"`
}

// Owner is a single owner principal — user or service principal — of a group.
type Owner struct {
	ID                string `json:"id"`
	ODataType         string `json:"@odata.type"`
	DisplayName       string `json:"displayName"`
	UserPrincipalName string `json:"userPrincipalName"`
	AppID             string `json:"appId"`
}

type ownerPage struct {
	Value    []Owner `json:"value"`
	NextLink string  `json:"@odata.nextLink"`
}

// ListGroupOwners walks every group in `groups` and fetches the owners list
// for each. N+1 by design — Graph doesn't have a bulk owners endpoint — so
// callers should pre-filter to interesting groups (admin-pattern names,
// dynamic membership, public M365) before invoking. The function is
// tolerant of per-group 403s: a group whose owners can't be read returns
// an empty Owners slice rather than aborting the whole sweep.
func ListGroupOwners(accessToken string, groups []Group) ([]GroupWithOwners, error) {
	out := make([]GroupWithOwners, 0, len(groups))
	for _, g := range groups {
		owners, err := listOwnersForGroup(accessToken, g.ID)
		if err != nil {
			owners = nil // tolerate per-group failures
		}
		out = append(out, GroupWithOwners{
			GroupID:     g.ID,
			DisplayName: g.DisplayName,
			GroupTypes:  g.GroupTypes,
			Owners:      owners,
		})
	}
	return out, nil
}

func listOwnersForGroup(accessToken, groupID string) ([]Owner, error) {
	u := fmt.Sprintf("%s/groups/%s/owners?$select=id,displayName,userPrincipalName,appId", base, url.PathEscape(groupID))
	var all []Owner
	for u != "" {
		var page ownerPage
		next, err := get(accessToken, u, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		u = next
	}
	return all, nil
}
