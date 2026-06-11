// Package graph wraps the Microsoft Graph v1.0 API for the small set of
// resources azprowl currently enumerates.
package graph

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const base = "https://graph.microsoft.com/v1.0"

// get fetches a single page from the Graph API and unmarshals into out.
// Returns the nextLink (empty string when done).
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

// Device is a Graph device record.
type Device struct {
	ID                     string `json:"id"`
	DisplayName            string `json:"displayName"`
	OperatingSystem        string `json:"operatingSystem"`
	OperatingSystemVersion string `json:"operatingSystemVersion"`
	IsCompliant            *bool  `json:"isCompliant"`
	IsManaged              *bool  `json:"isManaged"`
	TrustType              string `json:"trustType"`
	ApproximateLastSignIn  string `json:"approximateLastSignInDateTime"`
}

type devicePage struct {
	Value    []Device `json:"value"`
	NextLink string   `json:"@odata.nextLink"`
}

// ListDevices enumerates all registered devices via Graph.
func ListDevices(accessToken string) ([]Device, error) {
	url := base + "/devices?$select=id,displayName,operatingSystem,operatingSystemVersion,isCompliant,isManaged,trustType,approximateLastSignInDateTime&$top=999"
	var all []Device
	for url != "" {
		var page devicePage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}

// RequiredResourceAccess is one app's declared dependency on a target
// API. resourceAppId points to a service principal (00000003-…-00000000
// = Microsoft Graph), and resourceAccess enumerates the role/scope IDs
// the app is requesting. We surface this so the UI can score apps that
// declare dangerous Graph application permissions (Application.ReadWrite,
// AppRoleAssignment.ReadWrite, RoleManagement.ReadWrite, etc.) — those
// apps' owners and added credentials become shadow admins by virtue of
// what the app can do once granted.
type RequiredResourceAccess struct {
	ResourceAppID  string           `json:"resourceAppId"`
	ResourceAccess []ResourceAccess `json:"resourceAccess"`
}

type ResourceAccess struct {
	ID   string `json:"id"`
	Type string `json:"type"` // "Role" = application permission, "Scope" = delegated
}

// Application is a Graph application registration.
type Application struct {
	ID                     string                   `json:"id"`
	AppID                  string                   `json:"appId"`
	DisplayName            string                   `json:"displayName"`
	CreatedDateTime        string                   `json:"createdDateTime"`
	SignInAudience         string                   `json:"signInAudience"`
	PublisherDomain        string                   `json:"publisherDomain"`
	RequiredResourceAccess []RequiredResourceAccess `json:"requiredResourceAccess"`
}

type appPage struct {
	Value    []Application `json:"value"`
	NextLink string        `json:"@odata.nextLink"`
}

// ListApplications enumerates all app registrations via Graph.
func ListApplications(accessToken string) ([]Application, error) {
	url := base + "/applications?$select=id,appId,displayName,createdDateTime,signInAudience,publisherDomain,requiredResourceAccess&$top=999"
	var all []Application
	for url != "" {
		var page appPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}

// CAPConditions holds the conditions block of a Conditional Access Policy.
type CAPConditions struct {
	Users struct {
		IncludeUsers  []string `json:"includeUsers"`
		ExcludeUsers  []string `json:"excludeUsers"`
		IncludeGroups []string `json:"includeGroups"`
	} `json:"users"`
	Applications struct {
		IncludeApplications []string `json:"includeApplications"`
	} `json:"applications"`
}

// CAPGrantControls holds the grant-controls block of a CAP.
type CAPGrantControls struct {
	Operator        string   `json:"operator"`
	BuiltInControls []string `json:"builtInControls"`
}

// CAP is a Conditional Access Policy.
type CAP struct {
	ID            string            `json:"id"`
	DisplayName   string            `json:"displayName"`
	State         string            `json:"state"`
	CreatedAt     string            `json:"createdDateTime"`
	ModifiedAt    string            `json:"modifiedDateTime"`
	Conditions    CAPConditions     `json:"conditions"`
	GrantControls *CAPGrantControls `json:"grantControls"`
}

type capPage struct {
	Value    []CAP  `json:"value"`
	NextLink string `json:"@odata.nextLink"`
}

// ListCAPs enumerates all Conditional Access Policies via Graph.
func ListCAPs(accessToken string) ([]CAP, error) {
	url := base + "/identity/conditionalAccess/policies"
	var all []CAP
	for url != "" {
		var page capPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}

// DriveItemFolder marks a drive item as a folder and reports child count.
type DriveItemFolder struct {
	ChildCount int `json:"childCount"`
}

// DriveItem is a single OneDrive item (file or folder).
type DriveItem struct {
	ID                   string           `json:"id"`
	Name                 string           `json:"name"`
	Size                 int64            `json:"size"`
	LastModifiedDateTime string           `json:"lastModifiedDateTime"`
	Folder               *DriveItemFolder `json:"folder"`
	DownloadURL          string           `json:"@microsoft.graph.downloadUrl"`
	WebURL               string           `json:"webUrl"`
}

type driveItemPage struct {
	Value    []DriveItem `json:"value"`
	NextLink string      `json:"@odata.nextLink"`
}

// ListOwnDrive enumerates the current user's OneDrive root children.
func ListOwnDrive(accessToken string) ([]DriveItem, error) {
	root := base + "/me/drive/root/children?$select=id,name,size,lastModifiedDateTime,folder,webUrl&$top=200"
	all, err := fetchDriveItems(accessToken, root)
	if err != nil && strings.Contains(err.Error(), "404") {
		type driveRef struct {
			ID string `json:"id"`
		}
		type drivesPage struct {
			Value []driveRef `json:"value"`
		}
		var dp drivesPage
		_, rerr := get(accessToken, base+"/me/drives", &dp)
		if rerr != nil || len(dp.Value) == 0 {
			return nil, err
		}
		fallback := fmt.Sprintf("%s/drives/%s/root/children?$select=id,name,size,lastModifiedDateTime,folder,webUrl&$top=200",
			base, dp.Value[0].ID)
		return fetchDriveItems(accessToken, fallback)
	}
	return all, err
}

func fetchDriveItems(accessToken, startURL string) ([]DriveItem, error) {
	var all []DriveItem
	url := startURL
	for url != "" {
		var page driveItemPage
		next, err := get(accessToken, url, &page)
		if err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		url = next
	}
	return all, nil
}
