// Package store provides a small bbolt-backed token database.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

const (
	dbFileName  = ".azprowl.db"
	tokenBucket = "tokens"
)

// TokenEntry is a persisted token record.
type TokenEntry struct {
	ID           string    `json:"id"`
	Label        string    `json:"label"`
	TenantID     string    `json:"tenantId"`
	ClientID     string    `json:"clientId"`
	AccessToken  string    `json:"accessToken"`
	RefreshToken string    `json:"refreshToken"`
	ExpiresAt    time.Time `json:"expiresAt"`
	Scopes       string    `json:"scopes"`

	// CreatedAt drives the Tokens list ordering (newest first). Set on Save
	// if zero; older bbolt records without it sort to the bottom.
	CreatedAt time.Time `json:"createdAt"`

	// Notes is operator-authored free text shown in the Info pane on the
	// Tokens page. Persisted alongside the token so the UI can edit it
	// without juggling a separate sidecar store.
	Notes string `json:"notes,omitempty"`
}

var db *bolt.DB

// Open opens (or creates) ~/.azprowl.db and ensures the tokens bucket exists.
func Open() error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("home dir: %w", err)
	}
	path := filepath.Join(home, dbFileName)

	db, err = bolt.Open(path, 0600, &bolt.Options{Timeout: 2 * time.Second})
	if err != nil {
		return fmt.Errorf("open db %s: %w", path, err)
	}

	return db.Update(func(tx *bolt.Tx) error {
		_, err := tx.CreateBucketIfNotExists([]byte(tokenBucket))
		return err
	})
}

// Save writes (or overwrites) a TokenEntry keyed by its ID.
// If t.ID is empty a random 8-byte hex ID is generated automatically.
// If t.CreatedAt is zero it's stamped with the current time.
func Save(t TokenEntry) error {
	if t.ID == "" {
		b := make([]byte, 8)
		if _, err := rand.Read(b); err != nil {
			return fmt.Errorf("generate id: %w", err)
		}
		t.ID = hex.EncodeToString(b)
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now()
	}
	data, err := json.Marshal(t)
	if err != nil {
		return err
	}
	return db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(tokenBucket)).Put([]byte(t.ID), data)
	})
}

// Get retrieves a single TokenEntry by ID.
func Get(id string) (TokenEntry, error) {
	var t TokenEntry
	err := db.View(func(tx *bolt.Tx) error {
		v := tx.Bucket([]byte(tokenBucket)).Get([]byte(id))
		if v == nil {
			return fmt.Errorf("token %q not found", id)
		}
		return json.Unmarshal(v, &t)
	})
	return t, err
}

// List returns all stored TokenEntry records.
func List() ([]TokenEntry, error) {
	var tokens []TokenEntry
	err := db.View(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(tokenBucket)).ForEach(func(_, v []byte) error {
			var t TokenEntry
			if err := json.Unmarshal(v, &t); err != nil {
				return err
			}
			tokens = append(tokens, t)
			return nil
		})
	})
	return tokens, err
}

// Delete removes a token by ID.
func Delete(id string) error {
	return db.Update(func(tx *bolt.Tx) error {
		return tx.Bucket([]byte(tokenBucket)).Delete([]byte(id))
	})
}
