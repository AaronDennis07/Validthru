package certinfo_test

import (
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/AaronDennis07/Validthru/internal/certinfo"
	"github.com/AaronDennis07/Validthru/internal/testutil"
)

func TestParseChainPEMSkipsKeys(t *testing.T) {
	ca := testutil.NewCA(t, "Test CA")
	leaf := ca.IssueDays(t, 30, "example.test")
	data := append(append(append([]byte{}, leaf.KeyPEM...), leaf.PEM...), ca.PEM...)

	certs, err := certinfo.ParseChain(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(certs) != 2 {
		t.Fatalf("want 2 certs, got %d", len(certs))
	}
	if certs[0].Subject.CommonName != "example.test" {
		t.Errorf("leaf first: got %q", certs[0].Subject.CommonName)
	}
}

func TestParseChainDER(t *testing.T) {
	ca := testutil.NewCA(t, "Test CA")
	certs, err := certinfo.ParseChain(ca.Cert.Raw)
	if err != nil || len(certs) != 1 {
		t.Fatalf("DER parse: %v, %d certs", err, len(certs))
	}
}

func TestParseChainNoCerts(t *testing.T) {
	ca := testutil.NewCA(t, "Test CA")
	leaf := ca.IssueDays(t, 30, "example.test")
	if _, err := certinfo.ParseChain(leaf.KeyPEM); !errors.Is(err, certinfo.ErrNoCertificates) {
		t.Fatalf("want ErrNoCertificates, got %v", err)
	}
}

func TestExtract(t *testing.T) {
	ca := testutil.NewCA(t, "Test CA")
	leaf := ca.IssueDays(t, 30, "example.test", "www.example.test", "10.0.0.1")
	info := certinfo.Extract(leaf.Cert)
	if info.SubjectCN != "example.test" || len(info.SANs) != 3 || info.SANs[2] != "10.0.0.1" {
		t.Errorf("unexpected subject/SANs: %+v", info)
	}
	if info.IssuerCN != "Test CA" || info.IssuerOrg != "Test CA Org" {
		t.Errorf("issuer: %q / %q", info.IssuerCN, info.IssuerOrg)
	}
	if info.KeyAlgorithm != "ECDSA" || info.KeySize != 256 {
		t.Errorf("key: %s %d", info.KeyAlgorithm, info.KeySize)
	}
	if len(info.Fingerprint) != 64 {
		t.Errorf("fingerprint length %d", len(info.Fingerprint))
	}
	if info.SelfSigned || certinfo.Extract(ca.Cert).SelfSigned != true {
		t.Error("self-signed detection wrong")
	}
}

func TestVerify(t *testing.T) {
	ca := testutil.NewCA(t, "Test CA")
	other := testutil.NewCA(t, "Other CA")
	leaf := ca.IssueDays(t, 30, "example.test")
	chain := []*x509.Certificate{leaf.Cert}
	now := time.Now()

	v := certinfo.Verify(chain, ca.Pool(), "example.test", now)
	if !v.ChainValid || v.HostnameValid == nil || !*v.HostnameValid {
		t.Errorf("expected valid: %+v", v)
	}

	v = certinfo.Verify(chain, other.Pool(), "example.test", now)
	if v.ChainValid || v.ChainError != "certificate signed by unknown authority" {
		t.Errorf("expected unknown authority: %+v", v)
	}

	v = certinfo.Verify(chain, ca.Pool(), "wrong.test", now)
	if !v.ChainValid || v.HostnameValid == nil || *v.HostnameValid {
		t.Errorf("expected hostname mismatch only: %+v", v)
	}

	v = certinfo.Verify(chain, ca.Pool(), "", now)
	if v.HostnameValid != nil {
		t.Error("hostname check should be skipped without a hostname")
	}
}

func TestVerifyExpiredChainStillJudged(t *testing.T) {
	ca := testutil.NewCA(t, "Test CA")
	leaf := ca.Issue(t, []string{"old.test"}, time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour))
	v := certinfo.Verify([]*x509.Certificate{leaf.Cert}, ca.Pool(), "old.test", time.Now())
	if !v.ChainValid {
		t.Errorf("expired cert from trusted CA should have a valid chain (expiry is reported separately): %+v", v)
	}
}

func TestDaysRemaining(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		after time.Duration
		want  int
	}{
		{23 * time.Hour, 0},
		{25 * time.Hour, 1},
		{30 * 24 * time.Hour, 30},
		{-time.Hour, -1},
		{-25 * time.Hour, -2},
	}
	for _, c := range cases {
		if got := certinfo.DaysRemaining(now.Add(c.after), now); got != c.want {
			t.Errorf("DaysRemaining(+%v) = %d, want %d", c.after, got, c.want)
		}
	}
}
