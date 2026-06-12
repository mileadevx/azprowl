package storage

import (
	"fmt"
	"path/filepath"
	"strings"

	"azprowl/internal/arm"
	"azprowl/internal/auth"
	"azprowl/internal/output"
	"azprowl/internal/sse"
	"azprowl/internal/store"
)

// Config holds all parameters for a Storage enumeration run.
type Config struct {
	RefreshToken       string
	ClientID           string
	TenantID           string
	StorageAccountName string
	OutputPath         string
	ListBlobs          bool

	// SourceLabel is the human label of the parent token that spawned
	// this run. Used when announcing child mints so the persisted
	// entries read as e.g. "graph-cli → ARM (Storage recon)".
	SourceLabel string
}

// Run orchestrates Azure Storage enumeration end-to-end.
func Run(cfg Config, logCh chan<- string) {

	sse.Banner(logCh, "PHASE 1 — TOKEN ACQUISITION")

	src := store.TokenEntry{
		TenantID:     cfg.TenantID,
		ClientID:     cfg.ClientID,
		RefreshToken: cfg.RefreshToken,
		Label:        cfg.SourceLabel,
	}

	sse.Info(logCh, "Requesting ARM access token (management.azure.com)...")
	armToken, err := auth.ExchangeAndAnnounce(
		logCh, src,
		"https://management.azure.com/.default",
		auth.MintLabel(cfg.SourceLabel, "ARM (Storage recon)"),
	)
	if err != nil {
		sse.Fail(logCh, "ARM token failed: %v", err)
		return
	}
	sse.OK(logCh, "ARM token acquired. Preview: %s", auth.Preview(armToken))

	sse.Info(logCh, "Requesting Storage access token (storage.azure.com)...")
	storageToken, err := auth.ExchangeAndAnnounce(
		logCh, src,
		"https://storage.azure.com/.default",
		auth.MintLabel(cfg.SourceLabel, "Storage data-plane"),
	)
	if err != nil {
		sse.Fail(logCh, "Storage token failed: %v", err)
		return
	}
	sse.OK(logCh, "Storage token acquired. Preview: %s", auth.Preview(storageToken))

	sse.Banner(logCh, "PHASE 2 — SUBSCRIPTION DISCOVERY")

	sub, err := arm.GetSubscription(armToken)
	if err != nil {
		sse.Fail(logCh, "Subscription discovery failed: %v", err)
		return
	}
	sse.OK(logCh, "Subscription : %s (%s)", sub.DisplayName, sub.SubscriptionID)
	sse.OK(logCh, "Tenant       : %s", sub.TenantID)

	sse.Banner(logCh, "PHASE 3 — STORAGE ACCOUNT ENUMERATION")

	sse.Info(logCh, "Enumerating Storage Accounts...")
	accounts, err := ListAccounts(armToken, sub.SubscriptionID, cfg.StorageAccountName)
	if err != nil {
		sse.Fail(logCh, "Storage account enumeration failed: %v", err)
		return
	}
	if len(accounts) == 0 {
		sse.Warn(logCh, "No Storage Accounts found.")
		return
	}
	sse.OK(logCh, "Found %d storage account(s):", len(accounts))
	for _, a := range accounts {
		blobEndpoint := a.Properties.PrimaryEndpoints.Blob
		if blobEndpoint == "" {
			blobEndpoint = fmt.Sprintf("https://%s.blob.core.windows.net/", a.Name)
		}
		logCh <- fmt.Sprintf("    Account Name      : %s", a.Name)
		logCh <- fmt.Sprintf("    Resource Group    : %s", arm.ResourceGroupFromID(a.ID))
		logCh <- fmt.Sprintf("    Location          : %s", a.Location)
		logCh <- fmt.Sprintf("    Kind              : %s", a.Kind)
		logCh <- fmt.Sprintf("    Blob Endpoint     : %s", blobEndpoint)
		logCh <- fmt.Sprintf("    Public Blob Access: %s", arm.BoolStr(a.Properties.AllowBlobPublicAccess))
		logCh <- fmt.Sprintf("    HTTPS Only        : %s", arm.BoolStr(a.Properties.HTTPSOnly))
		logCh <- ""
	}

	if err := output.EnsureDir(cfg.OutputPath); err != nil {
		sse.Fail(logCh, "Cannot create output directory: %v", err)
		return
	}
	sse.OK(logCh, "Output directory: %s", cfg.OutputPath)

	for _, account := range accounts {
		accountName := account.Name
		resourceGroup := arm.ResourceGroupFromID(account.ID)

		logCh <- ""
		logCh <- strings.Repeat("=", 63)
		logCh <- "  ACCOUNT: " + accountName
		logCh <- strings.Repeat("=", 63)

		sse.Banner(logCh, "PHASE 4 — RBAC PERMISSIONS: "+accountName)

		perms, err := arm.GetStorageRBACPermissions(armToken, sub.SubscriptionID, resourceGroup, accountName)
		if err != nil {
			sse.Fail(logCh, "RBAC check failed: %v", err)
		} else if len(perms) == 0 {
			sse.Warn(logCh, "No RBAC permissions returned.")
		} else {
			for _, p := range perms {
				logCh <- "    Actions        :"
				for _, a := range p.Actions {
					logCh <- "      - " + a
				}
				logCh <- "    NotActions     :"
				for _, a := range p.NotActions {
					logCh <- "      - " + a
				}
				logCh <- "    DataActions    :"
				for _, a := range p.DataActions {
					logCh <- "      - " + a
				}
				logCh <- "    NotDataActions :"
				for _, a := range p.NotDataActions {
					logCh <- "      - " + a
				}
			}
		}

		sse.Banner(logCh, "PHASE 5 — CONTAINERS: "+accountName)

		containers, err := ListContainersViaARM(armToken, sub.SubscriptionID, resourceGroup, accountName)
		if err != nil {
			sse.Fail(logCh, "Container enumeration failed: %v", err)
			continue
		}
		if len(containers) == 0 {
			sse.Warn(logCh, "No containers found (account is empty or access denied).")
			continue
		}
		sse.OK(logCh, "Found %d container(s):", len(containers))

		var outputLines []string
		outputLines = append(outputLines,
			"# Storage Account : "+accountName,
			"# Retrieved       : "+output.Now(),
			"",
		)

		for _, c := range containers {
			publicAccess := c.Properties.PublicAccess
			if publicAccess == "" {
				publicAccess = "None (private)"
			}
			logCh <- fmt.Sprintf("    Container    : %-40s  [access: %s]", c.Name, publicAccess)
			outputLines = append(outputLines,
				"Container    : "+c.Name,
				"Public Access: "+publicAccess,
				"Last Modified: "+c.Properties.LastModifiedTime,
			)

			if !cfg.ListBlobs {
				outputLines = append(outputLines, "")
				continue
			}

			sse.Info(logCh, "  Listing blobs in '%s'...", c.Name)
			blobs, err := ListBlobs(storageToken, accountName, c.Name)
			if err != nil {
				sse.Fail(logCh, "  Blob listing failed for '%s': %v", c.Name, err)
				outputLines = append(outputLines, "  Blobs: [listing failed: "+err.Error()+"]", "")
				continue
			}
			if len(blobs) == 0 {
				sse.Warn(logCh, "  No blobs found in '%s'.", c.Name)
				outputLines = append(outputLines, "  Blobs: [empty]", "")
				continue
			}
			sse.OK(logCh, "  Found %d blob(s) in '%s':", len(blobs), c.Name)
			outputLines = append(outputLines, fmt.Sprintf("  Blobs (%d):", len(blobs)))
			for _, b := range blobs {
				logCh <- fmt.Sprintf("    Blob : %-60s  [%d bytes]  %s",
					b.Name, b.ContentLength, b.ContentType)
				outputLines = append(outputLines,
					fmt.Sprintf("    - %-60s  %d bytes  %s  modified:%s",
						b.Name, b.ContentLength, b.ContentType, b.LastModified),
				)
			}
			outputLines = append(outputLines, "")
		}

		outFile := filepath.Join(cfg.OutputPath, accountName+"-storage.txt")
		if err := output.WriteText(outFile, strings.Join(outputLines, "\n")); err != nil {
			sse.Fail(logCh, "Could not write output file: %v", err)
		} else {
			sse.OK(logCh, "Results saved to: %s", outFile)
		}
	}

	sse.Banner(logCh, "STORAGE RECON COMPLETE — Output: "+cfg.OutputPath)
}
