// Command azprowl is the entry point for the azprowl CLI / web UI.
package main

import (
	"flag"
	"fmt"
	"os"

	"azprowl/internal/kv"
	"azprowl/internal/server"
)

func main() {
	addr := flag.String("addr", "127.0.0.1", "Address for the web UI to listen on")
	port := flag.String("port", "8080", "Port for the web UI to listen on")
	noOpen := flag.Bool("no-open", false, "Do not auto-open the browser on startup")

	refreshToken := flag.String("refresh-token", "", "OAuth refresh token (headless mode)")
	clientID := flag.String("client-id", "", "Azure AD Application (Client) ID (headless mode)")
	tenantID := flag.String("tenant-id", "", "Azure AD Tenant ID (headless mode)")
	vaultName := flag.String("vault-name", "", "Target a specific vault (optional — blank enumerates all)")
	outputPath := flag.String("output", "./KVReconOutput", "Directory for saved output")

	flag.Parse()

	if *refreshToken != "" || *clientID != "" || *tenantID != "" {
		missing := false
		if *refreshToken == "" {
			fmt.Fprintln(os.Stderr, "error: -refresh-token is required")
			missing = true
		}
		if *clientID == "" {
			fmt.Fprintln(os.Stderr, "error: -client-id is required")
			missing = true
		}
		if *tenantID == "" {
			fmt.Fprintln(os.Stderr, "error: -tenant-id is required")
			missing = true
		}
		if missing {
			fmt.Fprintln(os.Stderr, "")
			flag.Usage()
			os.Exit(1)
		}

		cfg := kv.Config{
			RefreshToken: *refreshToken,
			ClientID:     *clientID,
			TenantID:     *tenantID,
			VaultName:    *vaultName,
			OutputPath:   *outputPath,
			KVAPIVersion: "7.4",
		}

		logCh := make(chan string, 512)
		go func() {
			kv.Run(cfg, logCh)
			close(logCh)
		}()

		for line := range logCh {
			fmt.Println(line)
		}
		return
	}

	server.Start(*addr, *port, !*noOpen)
}
