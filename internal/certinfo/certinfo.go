// Package certinfo extracts monitoring-relevant metadata from X.509
// certificates and verifies certificate chains. It is shared by the server
// and the agent.
package certinfo

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
)

// Info is the normalized metadata Validthru tracks for a leaf certificate.
type Info struct {
	Fingerprint        string    `json:"fingerprint_sha256"`
	SubjectCN          string    `json:"subject_cn"`
	Subject            string    `json:"subject"`
	SANs               []string  `json:"sans"`
	IssuerCN           string    `json:"issuer_cn"`
	IssuerOrg          string    `json:"issuer_org"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	KeyAlgorithm       string    `json:"key_algorithm"`
	KeySize            int       `json:"key_size"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	IsCA               bool      `json:"is_ca"`
	SelfSigned         bool      `json:"self_signed"`
}

// Extract builds an Info from a parsed certificate.
func Extract(c *x509.Certificate) Info {
	sum := sha256.Sum256(c.Raw)
	algo, size := keyInfo(c)

	sans := make([]string, 0, len(c.DNSNames)+len(c.IPAddresses)+len(c.EmailAddresses)+len(c.URIs))
	sans = append(sans, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		sans = append(sans, ip.String())
	}
	sans = append(sans, c.EmailAddresses...)
	for _, u := range c.URIs {
		sans = append(sans, u.String())
	}

	return Info{
		Fingerprint:        hex.EncodeToString(sum[:]),
		SubjectCN:          c.Subject.CommonName,
		Subject:            c.Subject.String(),
		SANs:               sans,
		IssuerCN:           c.Issuer.CommonName,
		IssuerOrg:          strings.Join(c.Issuer.Organization, ", "),
		Issuer:             c.Issuer.String(),
		Serial:             formatSerial(c),
		NotBefore:          c.NotBefore.UTC(),
		NotAfter:           c.NotAfter.UTC(),
		KeyAlgorithm:       algo,
		KeySize:            size,
		SignatureAlgorithm: c.SignatureAlgorithm.String(),
		IsCA:               c.IsCA,
		SelfSigned:         isSelfSigned(c),
	}
}

// DisplayName returns the best human-readable name for the certificate.
func (i Info) DisplayName() string {
	if i.SubjectCN != "" {
		return i.SubjectCN
	}
	if len(i.SANs) > 0 {
		return i.SANs[0]
	}
	return i.Subject
}

// DaysRemaining returns whole days until expiry relative to now. Negative
// values mean the certificate has already expired. The value is floored so
// that a certificate expiring in 23 hours reports 0 days.
func DaysRemaining(notAfter, now time.Time) int {
	return int(math.Floor(notAfter.Sub(now).Hours() / 24))
}

func formatSerial(c *x509.Certificate) string {
	if c.SerialNumber == nil {
		return ""
	}
	b := c.SerialNumber.Bytes()
	parts := make([]string, len(b))
	for i, v := range b {
		parts[i] = fmt.Sprintf("%02X", v)
	}
	return strings.Join(parts, ":")
}

func keyInfo(c *x509.Certificate) (string, int) {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		return "Ed25519", 256
	default:
		return c.PublicKeyAlgorithm.String(), 0
	}
}

func isSelfSigned(c *x509.Certificate) bool {
	if !strings.EqualFold(c.Subject.String(), c.Issuer.String()) {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

// ErrNoCertificates is returned when input contains no certificates.
var ErrNoCertificates = errors.New("no certificates found")

// ParseChain parses PEM or DER encoded data into certificates, preserving
// order. PEM blocks that are not certificates (e.g. private keys) are
// skipped and never retained.
func ParseChain(data []byte) ([]*x509.Certificate, error) {
	trimmed := strings.TrimSpace(string(data))
	if strings.HasPrefix(trimmed, "-----BEGIN") {
		var certs []*x509.Certificate
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" && block.Type != "TRUSTED CERTIFICATE" {
				continue
			}
			c, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse certificate %d: %w", len(certs)+1, err)
			}
			certs = append(certs, c)
		}
		if len(certs) == 0 {
			return nil, ErrNoCertificates
		}
		return certs, nil
	}

	certs, err := x509.ParseCertificates(data)
	if err != nil {
		return nil, fmt.Errorf("parse DER: %w", err)
	}
	if len(certs) == 0 {
		return nil, ErrNoCertificates
	}
	return certs, nil
}

// EncodePEM encodes certificates as a PEM bundle.
func EncodePEM(certs []*x509.Certificate) []string {
	out := make([]string, len(certs))
	for i, c := range certs {
		out[i] = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return out
}

// Verification describes the outcome of chain and hostname checks.
type Verification struct {
	ChainValid bool   `json:"chain_valid"`
	ChainError string `json:"chain_error,omitempty"`
	// HostnameValid is nil when no hostname check applies (e.g. file sources).
	HostnameValid *bool  `json:"hostname_valid,omitempty"`
	HostnameError string `json:"hostname_error,omitempty"`
}

// Verify checks the leaf (chain[0]) against roots, using the remaining
// certificates as intermediates. Chain trust and hostname matching are
// evaluated independently so users can see exactly what is wrong.
// Expiry is deliberately not treated as a chain error here: expiry has its
// own status, and reporting it twice is noise. A nil roots pool means the
// system pool.
func Verify(chain []*x509.Certificate, roots *x509.CertPool, hostname string, now time.Time) Verification {
	var v Verification
	if len(chain) == 0 {
		v.ChainError = ErrNoCertificates.Error()
		return v
	}
	leaf := chain[0]

	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}

	// Verify at a time inside the leaf's validity window so an expired (or
	// not yet valid) certificate's chain can still be judged on its merits:
	// the last moment it was valid, or the first moment it will be.
	at := now
	switch {
	case at.After(leaf.NotAfter):
		at = leaf.NotAfter.Add(-time.Second)
	case at.Before(leaf.NotBefore):
		at = leaf.NotBefore.Add(time.Second)
	}

	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		CurrentTime:   at,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if _, err := leaf.Verify(opts); err != nil {
		v.ChainError = simplifyError(err)
	} else {
		v.ChainValid = true
	}

	if hostname != "" {
		ok := leaf.VerifyHostname(hostname) == nil
		v.HostnameValid = &ok
		if !ok {
			v.HostnameError = fmt.Sprintf("certificate is not valid for %q", hostname)
		}
	}
	return v
}

func simplifyError(err error) string {
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return "certificate signed by unknown authority"
	}
	var inv x509.CertificateInvalidError
	if errors.As(err, &inv) {
		return "invalid certificate: " + inv.Error()
	}
	return err.Error()
}

// LoadPool returns a cert pool from the system roots plus any PEM files
// given. With useSystem=false only the extra files are trusted.
func LoadPool(useSystem bool, pemData ...[]byte) (*x509.CertPool, error) {
	var pool *x509.CertPool
	if useSystem {
		p, err := x509.SystemCertPool()
		if err != nil || p == nil {
			p = x509.NewCertPool()
		}
		pool = p
	} else {
		pool = x509.NewCertPool()
	}
	for i, d := range pemData {
		if len(d) == 0 {
			continue
		}
		if !pool.AppendCertsFromPEM(d) {
			return nil, fmt.Errorf("CA bundle %d contains no valid certificates", i+1)
		}
	}
	return pool, nil
}
