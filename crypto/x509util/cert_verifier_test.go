// Copyright (c) 2026, Loïc Sikidi
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509util_test

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"testing"
	"time"

	"github.com/loicsikidi/go-utils/crypto/pkiutil/tinyca"
	"github.com/loicsikidi/go-utils/crypto/x509util"
)

type mockCache struct {
	certs []*x509.Certificate
}

func (m *mockCache) FindFunc(fn func(c *x509.Certificate) bool) *x509.Certificate {
	for _, cert := range m.certs {
		if fn(cert) {
			return cert
		}
	}
	return nil
}

func TestGetChain_ThreeLevel(t *testing.T) {
	ca := tinyca.Must()
	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject: pkix.Name{CommonName: "Leaf"},
	})

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	chain, err := tc.GetFullChain(t.Context(), leaf, []*x509.Certificate{ca.Intermediate, ca.Root})
	if err != nil {
		t.Fatalf("GetChain failed: %v", err)
	}

	if len(chain) != 2 {
		t.Fatalf("expected chain length 2, got %d", len(chain))
	}

	if chain[0].Subject.CommonName != "Intermediate CA" {
		t.Errorf("expected intermediate in chain[0], got %s", chain[0].Subject.CommonName)
	}

	if chain[1].Subject.CommonName != "Root CA" {
		t.Errorf("expected root in chain[1], got %s", chain[1].Subject.CommonName)
	}
}

func TestGetChain_RootOnly(t *testing.T) {
	ca := tinyca.Must()

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	chain, err := tc.GetFullChain(t.Context(), ca.Root, nil)
	if err != nil {
		t.Fatalf("GetChain failed: %v", err)
	}

	if len(chain) != 0 {
		t.Errorf("expected empty chain for root cert, got %d certs", len(chain))
	}
}

func TestCheckRevocation_NotRevoked(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		CRLDistributionPoints: []string{srv.CRLURL(tinyca.CATypeIntermediate)},
	})

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain: []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
	}

	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("Verify failed: %v", err)
	}
}

func TestCheckRevocation_Revoked(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		CRLDistributionPoints: []string{srv.CRLURL(tinyca.CATypeIntermediate)},
	})

	srv.RevokeCertificate(tinyca.CATypeIntermediate, leaf)

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain: []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
	}

	err = tc.Verify(t.Context(), leaf, revCfg)
	if !errors.Is(err, x509util.ErrCertificateRevoked) {
		t.Errorf("expected ErrCertificateRevoked, got %v", err)
	}
}

func TestCheckRevocation_NoCRLDP_FullChainFalse(t *testing.T) {
	ca := tinyca.Must()

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject: pkix.Name{CommonName: "test"},
	})

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain:     []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
		FullChain: false,
	}

	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("expected nil error for no CRLDP with FullChain=false, got %v", err)
	}
}

func TestAfterDownloadHook(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		IssuingCertificateURL: []string{srv.IssuerURL(tinyca.CATypeIntermediate)},
	})

	var hookCalls []struct {
		url  string
		kind string
	}

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
		AfterDownloadHook: func(u *url.URL, kind string) {
			hookCalls = append(hookCalls, struct {
				url  string
				kind string
			}{u.String(), kind})
		},
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	_, err = tc.GetFullChain(t.Context(), leaf, []*x509.Certificate{ca.Root})
	if err != nil {
		t.Fatalf("GetChain failed: %v", err)
	}

	if len(hookCalls) != 1 {
		t.Errorf("expected 1 hook call, got %d", len(hookCalls))
	}
	if len(hookCalls) > 0 {
		if hookCalls[0].url != srv.IssuerURL(tinyca.CATypeIntermediate) {
			t.Errorf("expected hook URL %s, got %s", srv.IssuerURL(tinyca.CATypeIntermediate), hookCalls[0].url)
		}
		if hookCalls[0].kind != "certificate" {
			t.Errorf("expected hook kind certificate, got %s", hookCalls[0].kind)
		}
	}
}

func TestCheckRevocation_CRLNotFound(t *testing.T) {
	ca := tinyca.Must()

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		CRLDistributionPoints: []string{"http://nonexistent.example.com/crl"},
	})

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain: []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
	}

	err = tc.Verify(t.Context(), leaf, revCfg)
	if !errors.Is(err, x509util.ErrCRLNotFound) {
		t.Errorf("expected ErrCRLNotFound, got %v", err)
	}
}

func TestGetChain_WithCache(t *testing.T) {
	ca := tinyca.Must()

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject: pkix.Name{CommonName: "test"},
	})

	cache := &mockCache{
		certs: []*x509.Certificate{ca.Root, ca.Intermediate},
	}

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{Cache: cache})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	chain, err := tc.GetFullChain(t.Context(), leaf, nil)
	if err != nil {
		t.Fatalf("GetChain failed: %v", err)
	}

	if len(chain) != 2 {
		t.Fatalf("expected chain length 2, got %d", len(chain))
	}

	if chain[0].Subject.CommonName != "Intermediate CA" {
		t.Errorf("expected intermediate in chain[0], got %s", chain[0].Subject.CommonName)
	}

	if chain[1].Subject.CommonName != "Root CA" {
		t.Errorf("expected root in chain[1], got %s", chain[1].Subject.CommonName)
	}
}

// TestCRLSignedByRoot verifies that CertVerifier.Verify correctly handles CRLs signed by any certificate in the chain.
func TestCRLSignedByRoot(t *testing.T) {
	ca := tinyca.Must()

	srv := tinyca.NewServer(t, ca)

	// Generate a leaf certificate with CRLDP pointing to root's CRL
	leafCert, _, err := ca.Generate(tinyca.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "leaf.example.com",
		},
		CRLDistributionPoints: []string{srv.CRLURL(tinyca.CATypeRoot)},
		IssuingCertificateURL: []string{srv.IssuerURL(tinyca.CATypeIntermediate)},
	})
	if err != nil {
		t.Fatalf("Generate leaf certificate failed: %v", err)
	}

	// Revoke the leaf certificate using the root CA's CRL
	if err := srv.RevokeCertificate(tinyca.CATypeRoot, leafCert); err != nil {
		t.Fatalf("RevokeCertificate failed: %v", err)
	}

	verifier, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	ctx := t.Context()

	err = verifier.Verify(ctx, leafCert, x509util.RevocationConfig{
		Chain:     []*x509.Certificate{ca.Intermediate, ca.Root},
		FullChain: true,
	})
	if !errors.Is(err, x509util.ErrCertificateRevoked) {
		t.Errorf("Verify(FullChain=true) error = %v, want %v", err, x509util.ErrCertificateRevoked)
	}

	err = verifier.Verify(ctx, leafCert, x509util.RevocationConfig{
		Chain:     []*x509.Certificate{ca.Intermediate, ca.Root},
		FullChain: false,
	})
	if err == nil {
		t.Error("Verify(FullChain=false) expected error, got nil")
	} else if errors.Is(err, x509util.ErrCertificateRevoked) {
		t.Error("Verify(FullChain=false) should not detect revocation without access to Root CA")
	}
}

func generateCert(t *testing.T, template, parent *x509.Certificate, pubKey crypto.PublicKey, privKey crypto.PrivateKey) *x509.Certificate {
	t.Helper()
	if parent == nil {
		parent = template
	}
	certBytes, err := x509.CreateCertificate(rand.Reader, template, parent, pubKey, privKey)
	if err != nil {
		t.Fatalf("failed to create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(certBytes)
	if err != nil {
		t.Fatalf("failed to parse certificate: %v", err)
	}
	return cert
}

func generateKey(t *testing.T) (*ecdsa.PrivateKey, crypto.PublicKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	return key, key.Public()
}

func TestGetChain_MissingIntermediate(t *testing.T) {
	rootKey, rootPub := generateKey(t)
	_, leafPub := generateKey(t)

	root := generateCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, rootPub, rootKey)

	leafTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(3),
		Subject:               pkix.Name{CommonName: "Leaf"},
		Issuer:                pkix.Name{CommonName: "Missing Intermediate"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leaf := generateCert(t, leafTemplate, root, leafPub, rootKey)

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	_, err = tc.GetFullChain(t.Context(), leaf, nil)
	if !errors.Is(err, x509util.ErrChainIncomplete) {
		t.Errorf("expected ErrChainIncomplete, got %v", err)
	}
}

func TestGetChain_MaxDepthReached(t *testing.T) {
	keys := make([]*ecdsa.PrivateKey, 12)
	pubs := make([]crypto.PublicKey, 12)
	for i := range keys {
		keys[i], pubs[i] = generateKey(t)
	}

	certs := make([]*x509.Certificate, 12)
	certs[0] = generateCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Root CA"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, nil, pubs[0], keys[0])

	for i := 1; i < 11; i++ {
		certs[i] = generateCert(t, &x509.Certificate{
			SerialNumber:          big.NewInt(int64(i + 1)),
			Subject:               pkix.Name{CommonName: fmt.Sprintf("Intermediate CA %d", i)},
			Issuer:                certs[i-1].Subject,
			NotBefore:             time.Now(),
			NotAfter:              time.Now().Add(365 * 24 * time.Hour),
			KeyUsage:              x509.KeyUsageCertSign,
			BasicConstraintsValid: true,
			IsCA:                  true,
		}, certs[i-1], pubs[i], keys[i-1])
	}

	certs[11] = generateCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(12),
		Subject:               pkix.Name{CommonName: "Leaf"},
		Issuer:                certs[10].Subject,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  false,
	}, certs[10], pubs[11], keys[10])

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{MaxDepth: 5})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	_, err = tc.GetFullChain(t.Context(), certs[11], certs)
	if !errors.Is(err, x509util.ErrMaxDepthReached) {
		t.Errorf("expected ErrMaxDepthReached, got %v", err)
	}
}

func TestMaxURLsToTry_CRL(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	urls := make([]string, 7)
	for i := range urls {
		urls[i] = srv.CRLURL(tinyca.CATypeIntermediate)
	}

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		CRLDistributionPoints: urls,
	})

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain: []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
	}

	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("Verify failed: %v", err)
	}
}

func TestMaxURLsToTry_AIA(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	urls := make([]string, 7)
	for i := range urls {
		urls[i] = srv.IssuerURL(tinyca.CATypeIntermediate)
	}

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		IssuingCertificateURL: urls,
	})

	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	_, err = tc.GetFullChain(t.Context(), leaf, []*x509.Certificate{ca.Root})
	if err != nil {
		t.Fatalf("GetChain failed: %v", err)
	}
}

func TestCRLCaching_Simple(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		CRLDistributionPoints: []string{srv.CRLURL(tinyca.CATypeIntermediate)},
	})

	crlDownloadCount := 0
	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
		AfterDownloadHook: func(u *url.URL, kind string) {
			if kind == "crl" {
				crlDownloadCount++
			}
		},
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain: []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
	}

	// First verification should download the CRL
	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("first Verify failed: %v", err)
	}

	if crlDownloadCount != 1 {
		t.Errorf("expected 1 CRL download after first verification, got %d", crlDownloadCount)
	}

	// Second verification should use cached CRL
	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("second Verify failed: %v", err)
	}

	if crlDownloadCount != 1 {
		t.Errorf("expected 1 CRL download after second verification, got %d", crlDownloadCount)
	}
}

func TestCRLCaching_FullChain(t *testing.T) {
	ca := tinyca.Must()
	srv := tinyca.NewServer(t, ca)

	intermediateCRLURL := srv.CRLURL(tinyca.CATypeIntermediate)
	rootCRLURL := srv.CRLURL(tinyca.CATypeRoot)

	leaf, _, _ := ca.Generate(tinyca.CertificateRequest{
		Subject:               pkix.Name{CommonName: "test"},
		CRLDistributionPoints: []string{intermediateCRLURL},
	})

	// Modify the intermediate to have a CRL distribution point
	ca.Intermediate.CRLDistributionPoints = []string{rootCRLURL}

	crlDownloadCount := 0
	crlURLs := make(map[string]int)
	tc, err := x509util.NewCertVerifier(x509util.VerifierConfig{
		HttpClient: srv.Client(),
		AfterDownloadHook: func(u *url.URL, kind string) {
			if kind == "crl" {
				crlDownloadCount++
				crlURLs[u.String()]++
			}
		},
	})
	if err != nil {
		t.Fatalf("NewCertVerifier failed: %v", err)
	}

	revCfg := x509util.RevocationConfig{
		Chain:     []*x509.Certificate{leaf, ca.Intermediate, ca.Root},
		FullChain: true,
	}

	// First verification should download both CRLs
	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("first Verify failed: %v", err)
	}

	if crlDownloadCount != 2 {
		t.Errorf("expected 2 CRL downloads after first verification, got %d", crlDownloadCount)
	}

	if crlURLs[intermediateCRLURL] != 1 {
		t.Errorf("expected 1 download for intermediate CRL, got %d", crlURLs[intermediateCRLURL])
	}

	if crlURLs[rootCRLURL] != 1 {
		t.Errorf("expected 1 download for root CRL, got %d", crlURLs[rootCRLURL])
	}

	// Second verification should use cached CRLs
	err = tc.Verify(t.Context(), leaf, revCfg)
	if err != nil {
		t.Errorf("second Verify failed: %v", err)
	}

	if crlDownloadCount != 2 {
		t.Errorf("expected 2 CRL downloads after second verification (no new downloads), got %d", crlDownloadCount)
	}
}
