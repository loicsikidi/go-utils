// Copyright (c) 2026, Loïc Sikidi
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509util

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	goutils "github.com/loicsikidi/go-utils"
)

const (
	// MaxURLsToTry limits the number of URLs to attempt when downloading certificates or CRLs.
	MaxURLsToTry = 5
)

var (
	ErrMaxDepthReached    = errors.New("maximum download depth reached")
	ErrChainIncomplete    = errors.New("certificate chain cannot be completed")
	ErrIssuerNotFound     = errors.New("issuer certificate not found")
	ErrCertificateRevoked = errors.New("certificate is revoked")
	ErrCRLNotFound        = errors.New("crl not found")
	ErrNoIssuer           = errors.New("no issuer available to verify the CRL")
)

// RevocationConfig configures certificate revocation checking behavior.
type RevocationConfig struct {
	Chain     []*x509.Certificate
	FullChain bool
}

// cache defines the interface for a certificate cache.
//
// Note: it's a read-only cache.
type cache interface {
	FindFunc(fn func(c *x509.Certificate) bool) *x509.Certificate
}

// VerifierConfig configures a trust checker instance.
type VerifierConfig struct {
	MaxDepth          int
	HttpClient        httpClient
	Timeout           time.Duration
	Cache             cache
	AfterDownloadHook func(url *url.URL, kind string)
}

// CertVerifier is responsible for verifying if a certificate has been revoked.
//
// Note: currently, it only supports checking revocation via CRLs.
type CertVerifier struct {
	// downloader is responsible for downloading certificates and CRLs.
	downloader *trustDownloader
	// maxDepth is the maximum depth for certificate chain building.
	maxDepth int
	// cache is used to look up certificates.
	cache cache
	// afterDownloadHook is called after a certificate or CRL is downloaded.
	afterDownloadHook func(url *url.URL, kind string)
	// downloadedCerts keeps track of certificates that have been downloaded to avoid redundant downloads.
	downloadedCerts map[string]*x509.Certificate
	// downloadedCRLs keeps track of CRLs that have been downloaded to avoid redundant downloads.
	downloadedCRLs map[string]CRL
	// mu protects concurrent access to downloadedCerts and downloadedCRLs.
	mu sync.RWMutex
}

// CheckAndSetDefaults validates the configuration and sets default values.
func (c *VerifierConfig) CheckAndSetDefaults() error {
	if c.MaxDepth <= 0 {
		c.MaxDepth = 10
	}
	if c.Timeout <= 0 {
		c.Timeout = DefaultDownloadTimeout
	}
	if c.HttpClient == nil {
		c.HttpClient = http.DefaultClient
	}
	return nil
}

// NewCertVerifier creates a new certificate verifier with the provided configuration.
func NewCertVerifier(optionalCfg ...VerifierConfig) (*CertVerifier, error) {
	cfg := goutils.OptionalArg(optionalCfg)
	if err := cfg.CheckAndSetDefaults(); err != nil {
		return nil, err
	}

	return &CertVerifier{
		downloader: &trustDownloader{
			client:  cfg.HttpClient,
			timeout: cfg.Timeout,
		},
		maxDepth:          cfg.MaxDepth,
		cache:             cfg.Cache,
		afterDownloadHook: cfg.AfterDownloadHook,
		downloadedCerts:   make(map[string]*x509.Certificate),
		downloadedCRLs:    make(map[string]CRL),
	}, nil
}

// GetFullChain builds the certificate chain from the leaf certificate up to and including the root.
// Returns [ErrChainIncomplete] if the chain cannot be completed or [ErrMaxDepthReached] if the chain is too long.
func (t *CertVerifier) GetFullChain(ctx context.Context, cert *x509.Certificate, optionalChain ...[]*x509.Certificate) ([]*x509.Certificate, error) {
	var chain []*x509.Certificate
	current := cert

	outerChain := goutils.OptionalArg(optionalChain)

	for range t.maxDepth {
		if IsRoot(current) {
			return chain, nil
		}

		issuer, err := t.findIssuer(ctx, current, outerChain)
		if err != nil {
			return nil, err
		}
		if issuer == nil {
			return nil, ErrChainIncomplete
		}

		chain = append(chain, issuer)
		current = issuer
	}

	return nil, ErrMaxDepthReached
}

// Verify verifies if the given certificate has been revoked.
//
// Notes:
//   - if [cfg.FullChain] is true, checks all certificates in the chain. Otherwise, checks only the leaf certificate.
//   - if a certificate has no CRL distribution points, it is considered valid.
//   - special case: if [cfg.FullChain] is false and the certificate has no CRL distribution points, returns nil.
//
// Returns [ErrCertificateRevoked] if any certificate is revoked, or nil if all certificates are valid.
func (t *CertVerifier) Verify(ctx context.Context, cert *x509.Certificate, cfg RevocationConfig) error {
	if !cfg.FullChain {
		if len(cert.CRLDistributionPoints) == 0 {
			return nil
		}

		issuer, err := t.findIssuer(ctx, cert, cfg.Chain)
		if err != nil {
			return err
		}
		if issuer == nil {
			return ErrIssuerNotFound
		}

		return t.checkCertRevocation(ctx, cert, issuer)
	}

	chain, err := t.GetFullChain(ctx, cert, cfg.Chain)
	if err != nil {
		return err
	}

	certsToCheck := append([]*x509.Certificate{cert}, chain...)
	for _, certToCheck := range certsToCheck {
		// Skip root certificates as they are self-signed and trusted by definition
		if IsRoot(certToCheck) {
			continue
		}

		issuer, err := t.findIssuer(ctx, certToCheck, certsToCheck)
		if err != nil {
			return err
		}

		if issuer == nil {
			return ErrIssuerNotFound
		}

		if err := t.checkCertRevocation(ctx, certToCheck, CertificatesAbove(certToCheck, certsToCheck)...); err != nil {
			return err
		}
	}

	return nil
}

func (t *CertVerifier) getCRL(ctx context.Context, crlURL *url.URL) (CRL, error) {
	urlString := crlURL.String()

	t.mu.RLock()
	cachedCRL, exists := t.downloadedCRLs[urlString]
	t.mu.RUnlock()

	if exists {
		return cachedCRL, nil
	}

	crl, err := t.downloader.DownloadCRL(ctx, crlURL)
	if err != nil {
		return nil, err
	}

	t.mu.Lock()
	t.downloadedCRLs[urlString] = crl
	t.mu.Unlock()

	if t.afterDownloadHook != nil {
		t.afterDownloadHook(crlURL, "crl")
	}

	return crl, nil
}

func (t *CertVerifier) checkCertRevocation(ctx context.Context, cert *x509.Certificate, issuers ...*x509.Certificate) error {
	if len(cert.CRLDistributionPoints) == 0 {
		return nil
	}

	if len(issuers) == 0 {
		return ErrNoIssuer
	}

	crlURLs := parseURLs(cert.CRLDistributionPoints, MaxURLsToTry)
	for _, crlURL := range crlURLs {
		crl, err := t.getCRL(ctx, crlURL)
		if err != nil {
			continue
		}

		found := false
		for _, issuer := range issuers {
			if err := crl.Verify(issuer); err == nil {
				found = true
				break
			}
		}
		if !found {
			return fmt.Errorf("CRL signature verification failed")
		}

		if crl.IsRevoked(cert) {
			return ErrCertificateRevoked
		}

		return nil
	}

	return ErrCRLNotFound
}

func makeKey(cert *x509.Certificate) string {
	return cert.Subject.String() + cert.SerialNumber.String()
}

// parseURLs parses and validates a list of URL strings, returning only HTTP(S) URLs.
// It limits the number of URLs processed to maxURLs.
func parseURLs(urls []string, maxURLs int) []*url.URL {
	var result []*url.URL
	for i, u := range urls {
		if i >= maxURLs {
			break
		}

		if u == "" {
			continue
		}

		parsedURL, err := url.Parse(u)
		if err != nil {
			continue
		}

		if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
			continue
		}
		result = append(result, parsedURL)
	}
	return result
}

func (t *CertVerifier) findIssuer(ctx context.Context, cert *x509.Certificate, optionalChain ...[]*x509.Certificate) (*x509.Certificate, error) {
	// 1. Check optionalChain first
	chain := goutils.OptionalArg(optionalChain)
	for _, candidate := range chain {
		if cert.CheckSignatureFrom(candidate) == nil {
			return candidate, nil
		}
	}

	// 2. Check cache if provided
	if t.cache != nil {
		candidate := t.cache.FindFunc(func(c *x509.Certificate) bool {
			return bytes.Equal(c.RawSubject, cert.RawIssuer)
		})
		if candidate != nil && cert.CheckSignatureFrom(candidate) == nil {
			return candidate, nil
		}
	}

	// 3. Check internal downloaded certs
	t.mu.RLock()
	for _, issuer := range t.downloadedCerts {
		if bytes.Equal(issuer.RawSubject, cert.RawIssuer) {
			if cert.CheckSignatureFrom(issuer) == nil {
				t.mu.RUnlock()
				return issuer, nil
			}
		}
	}
	t.mu.RUnlock()

	// 4. Download from AIA
	aiaURLs := parseURLs(cert.IssuingCertificateURL, MaxURLsToTry)
	for _, aiaURL := range aiaURLs {
		issuer, err := t.downloader.DownloadCertificate(ctx, aiaURL)
		if err != nil {
			continue
		}

		t.mu.Lock()
		t.downloadedCerts[makeKey(issuer)] = issuer
		t.mu.Unlock()

		if t.afterDownloadHook != nil {
			t.afterDownloadHook(aiaURL, "certificate")
		}

		// should always works but let's be defensive
		if cert.CheckSignatureFrom(issuer) == nil {
			return issuer, nil
		}
	}

	return nil, nil
}
