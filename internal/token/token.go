// Package token generates and hashes opaque bearer secrets.
//
// Tokens are 32 random bytes encoded with base32 and prefixed with a short
// type marker (e.g. "vta_" for agents) so they are recognisable in logs and
// by secret scanners. Only a SHA-256 hash is ever stored.
package token

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/hex"
	"strings"
)

// Prefixes identify the token type.
const (
	PrefixAgent   = "vta_"
	PrefixAPI     = "vtk_"
	PrefixSession = "vts_"
)

var enc = base32.StdEncoding.WithPadding(base32.NoPadding)

// New returns a new random token with the given prefix.
func New(prefix string) string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("token: crypto/rand failed: " + err.Error())
	}
	return prefix + strings.ToLower(enc.EncodeToString(b))
}

// Hash returns the hex SHA-256 hash of a token. Tokens carry 256 bits of
// entropy so a fast hash is appropriate (no need for bcrypt).
func Hash(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// Display returns a short non-secret identifier for UI listings.
func Display(tok string) string {
	if len(tok) <= 12 {
		return tok
	}
	return tok[:12]
}

// Equal compares two strings in constant time.
func Equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
