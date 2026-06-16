package kv

import (
	"fmt"
	"path/filepath"
	"strings"
	"sync"

	"azprowl/internal/arm"
	"azprowl/internal/auth"
	"azprowl/internal/output"
	"azprowl/internal/sse"
	"azprowl/internal/store"
)

// Config holds all parameters for a Key Vault enumeration run.
type Config struct {
	RefreshToken string
	ClientID     string
	TenantID     string
	VaultName    string
	OutputPath   string
	KVAPIVersion string

	// SourceLabel is the human label of the parent token that spawned
	// this run. Used when announcing child mints so the persisted
	// entries read as e.g. "graph-cli → ARM (Key Vault)".
	SourceLabel string
}

// SecretRow is the structured per-secret record exposed to the UI. The
// log box still gets the human-readable streaming lines via logCh — this
// is the side-channel the inline Key Vault table renders from.
type SecretRow struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Exp         int64  `json:"exp"`        // unix epoch; 0 = no expiry
	ExpDisplay  string `json:"expDisplay"` // "No expiry" / "2026-04-12"
	ContentType string `json:"contentType"`
	Error       string `json:"error,omitempty"`
}

// CertRow is the structured per-certificate record exposed to the UI.
type CertRow struct {
	Name        string `json:"name"`
	Thumbprint  string `json:"thumbprint"`
	Enabled     bool   `json:"enabled"`
	Nbf         int64  `json:"nbf"`
	Exp         int64  `json:"exp"`
	NbfDisplay  string `json:"nbfDisplay"`
	ExpDisplay  string `json:"expDisplay"`
	ContentType string `json:"contentType"`
	Error       string `json:"error,omitempty"`
}

// VaultRow is the structured per-vault record. Aggregates secrets + certs +
// metadata so the renderFn can severity-bucket each vault at a glance.
type VaultRow struct {
	Name                  string      `json:"name"`
	ResourceGroup         string      `json:"resourceGroup"`
	Location              string      `json:"location"`
	VaultURI              string      `json:"vaultUri"`
	EnableSoftDelete      *bool       `json:"enableSoftDelete"`
	EnablePurgeProtection *bool       `json:"enablePurgeProtection"`
	RBACError             string      `json:"rbacError,omitempty"`
	Secrets               []SecretRow `json:"secrets"`
	Certs                 []CertRow   `json:"certs"`
	SecretsError          string      `json:"secretsError,omitempty"`
	CertsError            string      `json:"certsError,omitempty"`
}

// Result is the structured output of a Run, populated alongside the log
// stream. UI fetches this after the SSE `done` event.
type Result struct {
	mu             sync.Mutex
	SubscriptionID string     `json:"subscriptionId"`
	TenantID       string     `json:"tenantId"`
	Vaults         []VaultRow `json:"vaults"`
	Error          string     `json:"error,omitempty"`
}

// ResultSnapshot is a copy of Result safe to marshal (no embedded mutex)
// — returned from Snapshot() so the JSON encoder can't trigger
// "copies lock value" vet warnings.
type ResultSnapshot struct {
	SubscriptionID string     `json:"subscriptionId"`
	TenantID       string     `json:"tenantId"`
	Vaults         []VaultRow `json:"vaults"`
	Error          string     `json:"error,omitempty"`
}

// addVault appends a vault row under lock — Run is single-goroutine today
// but the lock keeps the API safe if it ever fans out.
func (r *Result) addVault(v VaultRow) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.Vaults = append(r.Vaults, v)
	r.mu.Unlock()
}

func (r *Result) setMeta(sub, tenant string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.SubscriptionID = sub
	r.TenantID = tenant
	r.mu.Unlock()
}

func (r *Result) setError(msg string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	r.Error = msg
	r.mu.Unlock()
}

// Snapshot returns a copy of the result safe for JSON marshalling without
// holding the lock.
func (r *Result) Snapshot() ResultSnapshot {
	if r == nil {
		return ResultSnapshot{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	out := ResultSnapshot{
		SubscriptionID: r.SubscriptionID,
		TenantID:       r.TenantID,
		Error:          r.Error,
	}
	if len(r.Vaults) > 0 {
		out.Vaults = append([]VaultRow{}, r.Vaults...)
	}
	return out
}

// Run orchestrates Key Vault enumeration end-to-end. The log stream is
// preserved (collapsible <details> in the UI); structured rows for the
// inline tables are returned via the optional *Result. Pass nil for
// log-only behaviour (legacy callers).
func Run(cfg Config, logCh chan<- string) {
	RunWithResult(cfg, logCh, nil)
}

// RunWithResult is Run that also populates a *Result for the inline UI
// tables. Errors are recorded both as log lines and on the matching
// Result field so the UI can render partial output even after a phase
// fails.
func RunWithResult(cfg Config, logCh chan<- string, res *Result) {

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
		auth.MintLabel(cfg.SourceLabel, "ARM (Key Vault)"),
	)
	if err != nil {
		sse.Fail(logCh, "ARM token failed: %v", err)
		res.setError("ARM token failed: " + err.Error())
		return
	}
	sse.OK(logCh, "ARM token acquired. Preview: %s", auth.Preview(armToken))

	sse.Info(logCh, "Requesting Key Vault access token (vault.azure.net)...")
	kvToken, err := auth.ExchangeAndAnnounce(
		logCh, src,
		"https://vault.azure.net/.default",
		auth.MintLabel(cfg.SourceLabel, "Key Vault data-plane"),
	)
	if err != nil {
		sse.Fail(logCh, "Key Vault token failed: %v", err)
		res.setError("Key Vault token failed: " + err.Error())
		return
	}
	sse.OK(logCh, "Key Vault token acquired. Preview: %s", auth.Preview(kvToken))

	sse.Banner(logCh, "PHASE 2 — SUBSCRIPTION DISCOVERY")

	// Walk EVERY subscription the principal can see, not just the first
	// enabled one. arm.GetSubscription stops at the first hit; if the
	// operator has KVs in subscription 2 or 3 (Compute would have shown
	// them since enum.go uses ListAllSubscriptions), they'd be silently
	// skipped here.
	subs, err := arm.ListAllSubscriptions(armToken)
	if err != nil {
		sse.Fail(logCh, "Subscription discovery failed: %v", err)
		res.setError("Subscription discovery failed: " + err.Error())
		return
	}
	if len(subs) == 0 {
		sse.Warn(logCh, "No subscriptions visible to the active token.")
		return
	}
	sse.OK(logCh, "Found %d subscription(s):", len(subs))
	for _, s := range subs {
		sse.OK(logCh, "    %s (%s)", s.DisplayName, s.SubscriptionID)
	}
	// Result.Meta carries a single sub id for back-compat with the UI's
	// per-run metadata strip — stamp the first one. The vault rows below
	// each carry their own resource id (which encodes the subscription
	// they actually live in), so downstream consumers can still tell.
	res.setMeta(subs[0].SubscriptionID, subs[0].TenantID)

	sse.Banner(logCh, "PHASE 3 — VAULT ENUMERATION")

	// Aggregate vaults across every subscription. Each entry remembers
	// the subscription it came from so the per-vault RBAC check below
	// can use the right sub id, not always subs[0].
	type vaultRef struct {
		vault arm.Vault
		subID string
	}
	var allVaults []vaultRef
	for _, sub := range subs {
		sse.Info(logCh, "Enumerating Key Vaults in %s...", sub.SubscriptionID)
		vaults, err := arm.ListVaults(armToken, sub.SubscriptionID, cfg.VaultName)
		if err != nil {
			sse.Warn(logCh, "  vault enum failed for %s: %v", sub.SubscriptionID, err)
			continue
		}
		if len(vaults) == 0 {
			sse.Info(logCh, "  no vaults in %s", sub.SubscriptionID)
			continue
		}
		sse.OK(logCh, "  found %d vault(s) in %s", len(vaults), sub.SubscriptionID)
		for _, v := range vaults {
			allVaults = append(allVaults, vaultRef{vault: v, subID: sub.SubscriptionID})
			logCh <- fmt.Sprintf("    Vault Name       : %s", v.Name)
			logCh <- fmt.Sprintf("    Resource Group   : %s", arm.ResourceGroupFromID(v.ID))
			logCh <- fmt.Sprintf("    Location         : %s", v.Location)
			logCh <- fmt.Sprintf("    Vault URI        : %s", v.Properties.VaultURI)
			logCh <- fmt.Sprintf("    Soft Delete      : %s", arm.BoolStr(v.Properties.EnableSoftDelete))
			logCh <- fmt.Sprintf("    Purge Protection : %s", arm.BoolStr(v.Properties.EnablePurgeProtection))
			logCh <- ""
		}
	}
	if len(allVaults) == 0 {
		sse.Warn(logCh, "No Key Vaults found across any subscription.")
		return
	}
	sse.OK(logCh, "Total: %d vault(s) across %d subscription(s)", len(allVaults), len(subs))

	if err := output.EnsureDir(cfg.OutputPath); err != nil {
		sse.Fail(logCh, "Cannot create output directory: %v", err)
		res.setError("Cannot create output directory: " + err.Error())
		return
	}
	sse.OK(logCh, "Output directory: %s", cfg.OutputPath)

	for _, vref := range allVaults {
		vault := vref.vault
		subID := vref.subID
		vaultName := vault.Name
		vaultURI := strings.TrimRight(vault.Properties.VaultURI, "/")
		resourceGroup := arm.ResourceGroupFromID(vault.ID)

		// Per-vault row populated as the phases progress; appended to
		// the result only at the bottom of this loop iteration so a
		// `continue` mid-phase still ships partial data to the UI.
		vrow := VaultRow{
			Name:                  vaultName,
			ResourceGroup:         resourceGroup,
			Location:              vault.Location,
			VaultURI:              vault.Properties.VaultURI,
			EnableSoftDelete:      vault.Properties.EnableSoftDelete,
			EnablePurgeProtection: vault.Properties.EnablePurgeProtection,
		}

		logCh <- ""
		logCh <- strings.Repeat("=", 63)
		logCh <- "  VAULT: " + vaultName
		logCh <- strings.Repeat("=", 63)

		sse.Banner(logCh, "PHASE 4 — RBAC PERMISSIONS: "+vaultName)

		perms, err := arm.GetRBACPermissions(armToken, subID, resourceGroup, vaultName)
		if err != nil {
			sse.Fail(logCh, "RBAC check failed: %v", err)
			vrow.RBACError = err.Error()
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

		sse.Banner(logCh, "PHASE 5 — SECRETS: "+vaultName)

		secretNames, err := ListSecretNames(kvToken, vaultURI, cfg.KVAPIVersion)
		if err != nil {
			sse.Fail(logCh, "Secret enumeration failed: %v", err)
			vrow.SecretsError = err.Error()
		} else if len(secretNames) == 0 {
			sse.Warn(logCh, "No secrets found.")
		} else {
			sse.OK(logCh, "Found %d secret(s):", len(secretNames))

			var secretLines []string
			secretLines = append(secretLines,
				"# Key Vault : "+vaultName,
				"# Retrieved : "+output.Now(),
				"",
			)

			for _, name := range secretNames {
				sr, err := GetSecret(kvToken, vaultURI, name, cfg.KVAPIVersion)
				if err != nil {
					sse.Fail(logCh, "Could not retrieve '%s': %v", name, err)
					secretLines = append(secretLines,
						"Secret Name  : "+name,
						"Value        : [RETRIEVAL FAILED - "+err.Error()+"]",
						"",
					)
					vrow.Secrets = append(vrow.Secrets, SecretRow{Name: name, Error: err.Error()})
					continue
				}
				ct := sr.ContentType
				if ct == "" {
					ct = "N/A"
				}
				logCh <- fmt.Sprintf("    Secret Name  : %s", name)
				logCh <- fmt.Sprintf("    Value        : %s", sr.Value)
				logCh <- fmt.Sprintf("    Enabled      : %v", sr.Attributes.Enabled)
				logCh <- fmt.Sprintf("    Expires      : %s", FormatExpiry(sr.Attributes.Exp))
				logCh <- fmt.Sprintf("    Content Type : %s", ct)
				logCh <- ""

				secretLines = append(secretLines,
					"Secret Name  : "+name,
					"Value        : "+sr.Value,
					fmt.Sprintf("Enabled      : %v", sr.Attributes.Enabled),
					"Expires      : "+FormatExpiry(sr.Attributes.Exp),
					"Content Type : "+ct,
					"",
				)
				vrow.Secrets = append(vrow.Secrets, SecretRow{
					Name:        name,
					Enabled:     sr.Attributes.Enabled,
					Exp:         sr.Attributes.Exp,
					ExpDisplay:  FormatExpiry(sr.Attributes.Exp),
					ContentType: ct,
				})
			}

			outFile := filepath.Join(cfg.OutputPath, vaultName+"-secrets.txt")
			if err := output.WriteText(outFile, strings.Join(secretLines, "\n")); err != nil {
				sse.Fail(logCh, "Could not write secrets file: %v", err)
			} else {
				sse.OK(logCh, "Secrets saved to: %s", outFile)
			}
		}

		sse.Banner(logCh, "PHASE 6 — CERTIFICATES: "+vaultName)

		certNames, err := ListCertNames(kvToken, vaultURI, cfg.KVAPIVersion)
		if err != nil {
			sse.Fail(logCh, "Certificate enumeration failed: %v", err)
			vrow.CertsError = err.Error()
			res.addVault(vrow)
			continue
		}
		if len(certNames) == 0 {
			sse.Warn(logCh, "No certificates found.")
			res.addVault(vrow)
			continue
		}
		sse.OK(logCh, "Found %d certificate(s):", len(certNames))

		for _, certName := range certNames {
			meta, err := GetCert(kvToken, vaultURI, certName, cfg.KVAPIVersion)
			if err != nil {
				sse.Fail(logCh, "Could not retrieve cert metadata '%s': %v", certName, err)
				vrow.Certs = append(vrow.Certs, CertRow{Name: certName, Error: err.Error()})
				continue
			}

			logCh <- fmt.Sprintf("    Certificate  : %s", certName)
			logCh <- fmt.Sprintf("    Thumbprint   : %s", meta.X5T)
			logCh <- fmt.Sprintf("    Enabled      : %v", meta.Attributes.Enabled)
			logCh <- fmt.Sprintf("    Valid From   : %s", FormatExpiry(meta.Attributes.Nbf))
			logCh <- fmt.Sprintf("    Expires      : %s", FormatExpiry(meta.Attributes.Exp))
			logCh <- fmt.Sprintf("    Content Type : %s", meta.Policy.SecretProperties.ContentType)
			vrow.Certs = append(vrow.Certs, CertRow{
				Name:        certName,
				Thumbprint:  meta.X5T,
				Enabled:     meta.Attributes.Enabled,
				Nbf:         meta.Attributes.Nbf,
				Exp:         meta.Attributes.Exp,
				NbfDisplay:  FormatExpiry(meta.Attributes.Nbf),
				ExpDisplay:  FormatExpiry(meta.Attributes.Exp),
				ContentType: meta.Policy.SecretProperties.ContentType,
			})

			bundle, contentType, err := GetCertBundle(kvToken, vaultURI, certName, cfg.KVAPIVersion)
			if err != nil {
				sse.Fail(logCh, "Private key export failed (secrets endpoint): %v", err)
				if meta.Cer != "" {
					cert, parseErr := ParseDERFromBase64(meta.Cer)
					if parseErr == nil {
						pemBytes := CertToPEM(cert.Raw)
						pemPath := filepath.Join(cfg.OutputPath,
							vaultName+"-"+certName+"-public-only.pem")
						if writeErr := output.WriteBinary(pemPath, pemBytes); writeErr == nil {
							sse.Warn(logCh, "Public cert (no private key) saved: %s", pemPath)
						} else {
							sse.Fail(logCh, "Public cert save failed: %v", writeErr)
						}
					}
				}
				logCh <- ""
				continue
			}

			pfxPath := filepath.Join(cfg.OutputPath, vaultName+"-"+certName+"-export.pfx")
			pemPath := filepath.Join(cfg.OutputPath, vaultName+"-"+certName+".pem")

			switch contentType {
			case "application/x-pkcs12", "":
				pfxBytes, leafCert, decodeErr := DecodePFXToLeafCert(bundle)
				if decodeErr != nil {
					sse.Fail(logCh, "PFX decode failed: %v", decodeErr)
					if len(pfxBytes) > 0 {
						if writeErr := output.WriteBinary(pfxPath, pfxBytes); writeErr == nil {
							sse.OK(logCh, "PFX saved (raw, cert parse failed): %s", pfxPath)
						}
					}
				} else {
					if writeErr := output.WriteBinary(pfxPath, pfxBytes); writeErr != nil {
						sse.Fail(logCh, "PFX save failed: %v", writeErr)
					} else {
						sse.OK(logCh, "PFX saved : %s", pfxPath)
					}
					if leafCert != nil {
						pemBytes := CertToPEM(leafCert.Raw)
						if writeErr := output.WriteBinary(pemPath, pemBytes); writeErr != nil {
							sse.Fail(logCh, "PEM save failed: %v", writeErr)
						} else {
							sse.OK(logCh, "PEM saved : %s", pemPath)
						}
					}
				}

			case "application/x-pem-file":
				if writeErr := output.WriteText(pemPath, bundle); writeErr != nil {
					sse.Fail(logCh, "PEM save failed: %v", writeErr)
				} else {
					sse.OK(logCh, "PEM saved : %s", pemPath)
				}

			default:
				rawPath := filepath.Join(cfg.OutputPath, vaultName+"-"+certName+"-raw.b64")
				sse.Warn(logCh, "Unknown content type '%s' — saving raw base64.", contentType)
				if writeErr := output.WriteText(rawPath, bundle); writeErr != nil {
					sse.Fail(logCh, "Raw save failed: %v", writeErr)
				} else {
					sse.OK(logCh, "Raw saved : %s", rawPath)
				}
			}

			logCh <- ""
		}

		// All phases done for this vault — ship the row to the result.
		res.addVault(vrow)
	}

	sse.Banner(logCh, "RECON COMPLETE — Output: "+cfg.OutputPath)
}
