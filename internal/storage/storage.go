// Package storage wraps Azure Blob Storage ARM + data-plane REST APIs.
package storage

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"azprowl/internal/arm"
)

const (
	armStorageAPI  = "2023-01-01"
	blobAPIVersion = "2020-04-08"
)

// Endpoints holds the per-service primary endpoint URLs on a storage account.
type Endpoints struct {
	Blob  string `json:"blob"`
	Table string `json:"table"`
	Queue string `json:"queue"`
	File  string `json:"file"`
}

// Encryption mirrors the ARM "properties.encryption" sub-object. Only the
// fields used by severity grading are captured; the JSON tag round-trips
// unknown nested data via the embedded raw map on AccountProps.
type Encryption struct {
	KeySource string `json:"keySource"`
}

// AccountProps holds ARM-level storage account properties.
type AccountProps struct {
	PrimaryEndpoints      Endpoints   `json:"primaryEndpoints"`
	AllowBlobPublicAccess *bool       `json:"allowBlobPublicAccess"`
	HTTPSOnly             *bool       `json:"supportsHttpsTrafficOnly"`
	Encryption            *Encryption `json:"encryption,omitempty"`
}

// Account represents an Azure Storage Account.
type Account struct {
	ID         string       `json:"id"`
	Name       string       `json:"name"`
	Location   string       `json:"location"`
	Kind       string       `json:"kind"`
	Properties AccountProps `json:"properties"`
}

type accountList struct {
	Value    []Account `json:"value"`
	NextLink string    `json:"nextLink"`
}

// ListAccounts returns all storage accounts in the subscription.
// If nameFilter is non-empty, only the matching account is returned.
func ListAccounts(armToken, subID, nameFilter string) ([]Account, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/providers/Microsoft.Storage/storageAccounts?api-version=%s",
		arm.Base, subID, armStorageAPI)
	var all []Account
	for uri != "" {
		var page accountList
		if err := arm.Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	if nameFilter == "" {
		return all, nil
	}
	for _, a := range all {
		if strings.EqualFold(a.Name, nameFilter) {
			return []Account{a}, nil
		}
	}
	return nil, fmt.Errorf("storage account %q not found in subscription", nameFilter)
}

// ContainerARM is a blob container returned by the ARM management API.
// Using ARM avoids the need for data-plane RBAC (Storage Blob Data Reader);
// only management-plane Reader access is required.
type ContainerARM struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		PublicAccess     string `json:"publicAccess"`
		LastModifiedTime string `json:"lastModifiedTime"`
	} `json:"properties"`
}

type containerARMList struct {
	Value    []ContainerARM `json:"value"`
	NextLink string         `json:"nextLink"`
}

// ListContainersViaARM lists blob containers using the ARM management API (paginated).
func ListContainersViaARM(armToken, subID, resourceGroup, accountName string) ([]ContainerARM, error) {
	uri := fmt.Sprintf(
		"%s/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Storage/storageAccounts/%s"+
			"/blobServices/default/containers?api-version=%s",
		arm.Base, subID, resourceGroup, accountName, armStorageAPI)
	var all []ContainerARM
	for uri != "" {
		var page containerARMList
		if err := arm.Get(armToken, uri, &page); err != nil {
			return nil, err
		}
		all = append(all, page.Value...)
		uri = page.NextLink
	}
	return all, nil
}

// Container is a single container returned by the data-plane list-containers call.
type Container struct {
	Name         string `xml:"Name"`
	PublicAccess string `xml:"Properties>PublicAccess"`
	LastModified string `xml:"Properties>Last-Modified"`
}

type containerListResponse struct {
	XMLName    xml.Name    `xml:"EnumerationResults"`
	Containers []Container `xml:"Containers>Container"`
	NextMarker string      `xml:"NextMarker"`
}

// ListContainers returns all containers in a Blob Storage account (paginated).
func ListContainers(storageToken, accountName string) ([]Container, error) {
	base := fmt.Sprintf("https://%s.blob.core.windows.net/?comp=list", accountName)
	var all []Container
	marker := ""
	for {
		uri := base
		if marker != "" {
			uri += "&marker=" + marker
		}
		body, err := blobGet(storageToken, uri)
		if err != nil {
			return all, err
		}
		var result containerListResponse
		if err := xml.Unmarshal(body, &result); err != nil {
			return all, fmt.Errorf("parse containers XML: %w", err)
		}
		all = append(all, result.Containers...)
		if result.NextMarker == "" {
			break
		}
		marker = result.NextMarker
	}
	return all, nil
}

// Blob is a single blob returned by the list-blobs call.
type Blob struct {
	Name          string `xml:"Name"`
	LastModified  string `xml:"Properties>Last-Modified"`
	ContentType   string `xml:"Properties>Content-Type"`
	ContentLength int64  `xml:"Properties>Content-Length"`
}

type blobListResponse struct {
	XMLName    xml.Name `xml:"EnumerationResults"`
	Blobs      []Blob   `xml:"Blobs>Blob"`
	NextMarker string   `xml:"NextMarker"`
}

// ListBlobs returns all blobs in a container (paginated).
func ListBlobs(storageToken, accountName, containerName string) ([]Blob, error) {
	base := fmt.Sprintf(
		"https://%s.blob.core.windows.net/%s?restype=container&comp=list",
		accountName, containerName)
	var all []Blob
	marker := ""
	for {
		uri := base
		if marker != "" {
			uri += "&marker=" + marker
		}
		body, err := blobGet(storageToken, uri)
		if err != nil {
			return all, err
		}
		var result blobListResponse
		if err := xml.Unmarshal(body, &result); err != nil {
			return all, fmt.Errorf("parse blobs XML: %w", err)
		}
		all = append(all, result.Blobs...)
		if result.NextMarker == "" {
			break
		}
		marker = result.NextMarker
	}
	return all, nil
}

// Prefix represents a virtual directory in hierarchical blob listing.
type Prefix struct {
	Name string `xml:"Name"`
}

type blobListHierarchicalResponse struct {
	XMLName      xml.Name `xml:"EnumerationResults"`
	Blobs        []Blob   `xml:"Blobs>Blob"`
	BlobPrefixes []Prefix `xml:"Blobs>BlobPrefix"`
	NextMarker   string   `xml:"NextMarker"`
}

// ListBlobsHierarchical lists blobs and virtual directories at a given prefix level.
func ListBlobsHierarchical(storageToken, accountName, containerName, prefix string) ([]Blob, []Prefix, error) {
	base := fmt.Sprintf(
		"https://%s.blob.core.windows.net/%s?restype=container&comp=list&delimiter=/",
		accountName, containerName)
	if prefix != "" {
		base += "&prefix=" + url.QueryEscape(prefix)
	}
	var allBlobs []Blob
	var allPrefixes []Prefix
	marker := ""
	for {
		uri := base
		if marker != "" {
			uri += "&marker=" + marker
		}
		body, err := blobGet(storageToken, uri)
		if err != nil {
			return allBlobs, allPrefixes, err
		}
		var result blobListHierarchicalResponse
		if err := xml.Unmarshal(body, &result); err != nil {
			return allBlobs, allPrefixes, fmt.Errorf("parse blobs XML: %w", err)
		}
		allBlobs = append(allBlobs, result.Blobs...)
		allPrefixes = append(allPrefixes, result.BlobPrefixes...)
		if result.NextMarker == "" {
			break
		}
		marker = result.NextMarker
	}
	return allBlobs, allPrefixes, nil
}

// DownloadBlob fetches the full content of a blob and returns the body, content-type, and total size.
func DownloadBlob(storageToken, accountName, containerName, blobName string) ([]byte, string, int64, error) {
	uri := fmt.Sprintf("https://%s.blob.core.windows.net/%s/%s",
		accountName, containerName, blobName)
	req, err := http.NewRequest(http.MethodGet, uri, nil)
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+storageToken)
	req.Header.Set("x-ms-version", blobAPIVersion)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, "", 0, fmt.Errorf("blob download: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(resp.Body)
		return nil, "", 0, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}

	contentType := resp.Header.Get("Content-Type")
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, contentType, 0, fmt.Errorf("reading blob body: %w", err)
	}
	return body, contentType, int64(len(body)), nil
}

func blobGet(storageToken, uri string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+storageToken)
	req.Header.Set("x-ms-version", blobAPIVersion)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("storage request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("reading response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, string(body))
	}
	return body, nil
}
