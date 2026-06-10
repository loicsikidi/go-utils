// Copyright (c) 2026, Loïc Sikidi
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509util

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net/http"
	"testing"
	"time"
)

type mockHTTPClient struct {
	responses     map[string][]byte
	errors        map[string]error
	requestedURLs []string
}

func (m *mockHTTPClient) Do(req *http.Request) (*http.Response, error) {
	m.requestedURLs = append(m.requestedURLs, req.URL.String())
	if err, ok := m.errors[req.URL.String()]; ok {
		return nil, err
	}
	if data, ok := m.responses[req.URL.String()]; ok {
		return &http.Response{
			StatusCode: 200,
			Body:       io.NopCloser(bytes.NewReader(data)),
		}, nil
	}
	return &http.Response{
		StatusCode: 404,
		Body:       io.NopCloser(bytes.NewReader(nil)),
	}, nil
}

func generateCert(t *testing.T, template *x509.Certificate, parent *x509.Certificate, pubKey crypto.PublicKey, privKey crypto.PrivateKey) *x509.Certificate {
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

type certOptions struct {
	serialNumber          int64
	commonName            string
	keyUsage              x509.KeyUsage
	crlDistributionPoints []string
	issuingCertificateURL []string
	authorityKeyID        []byte
	subjectKeyID          []byte
}

func createRootCA(t *testing.T, opts certOptions) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, pub := generateKey(t)

	if opts.serialNumber == 0 {
		opts.serialNumber = 1
	}
	if opts.commonName == "" {
		opts.commonName = "Root CA"
	}
	if opts.keyUsage == 0 {
		opts.keyUsage = x509.KeyUsageCertSign
	}
	if len(opts.subjectKeyID) == 0 {
		opts.subjectKeyID = []byte{1, 2, 3, 4}
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(opts.serialNumber),
		Subject:               pkix.Name{CommonName: opts.commonName},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              opts.keyUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          opts.subjectKeyID,
	}

	cert := generateCert(t, template, nil, pub, key)
	return cert, key
}

func createIntermediateCA(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, opts certOptions) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, pub := generateKey(t)

	if opts.serialNumber == 0 {
		opts.serialNumber = 2
	}
	if opts.commonName == "" {
		opts.commonName = "Intermediate CA"
	}
	if opts.keyUsage == 0 {
		opts.keyUsage = x509.KeyUsageCertSign
	}
	if len(opts.authorityKeyID) == 0 && len(parent.SubjectKeyId) > 0 {
		opts.authorityKeyID = parent.SubjectKeyId
	}
	if len(opts.subjectKeyID) == 0 {
		opts.subjectKeyID = []byte{5, 6, 7, 8}
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(opts.serialNumber),
		Subject:               pkix.Name{CommonName: opts.commonName},
		Issuer:                parent.Subject,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              opts.keyUsage,
		CRLDistributionPoints: opts.crlDistributionPoints,
		BasicConstraintsValid: true,
		IsCA:                  true,
		AuthorityKeyId:        opts.authorityKeyID,
		SubjectKeyId:          opts.subjectKeyID,
	}

	cert := generateCert(t, template, parent, pub, parentKey)
	return cert, key
}

func createLeafCert(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, opts certOptions) *x509.Certificate {
	t.Helper()
	_, pub := generateKey(t)

	if opts.serialNumber == 0 {
		opts.serialNumber = 3
	}
	if opts.commonName == "" {
		opts.commonName = "Leaf"
	}
	if opts.keyUsage == 0 {
		opts.keyUsage = x509.KeyUsageDigitalSignature
	}
	if len(opts.authorityKeyID) == 0 && len(parent.SubjectKeyId) > 0 {
		opts.authorityKeyID = parent.SubjectKeyId
	}

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(opts.serialNumber),
		Subject:               pkix.Name{CommonName: opts.commonName},
		Issuer:                parent.Subject,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              opts.keyUsage,
		CRLDistributionPoints: opts.crlDistributionPoints,
		IssuingCertificateURL: opts.issuingCertificateURL,
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        opts.authorityKeyID,
	}

	return generateCert(t, template, parent, pub, parentKey)
}

func createCRL(t *testing.T, issuer *x509.Certificate, issuerKey crypto.Signer, revokedSerials ...*big.Int) []byte {
	t.Helper()

	var entries []x509.RevocationListEntry
	for _, serial := range revokedSerials {
		entries = append(entries, x509.RevocationListEntry{
			SerialNumber:   serial,
			RevocationTime: time.Now(),
		})
	}

	template := &x509.RevocationList{
		Number:                    big.NewInt(1),
		ThisUpdate:                time.Now(),
		NextUpdate:                time.Now().Add(24 * time.Hour),
		RevokedCertificateEntries: entries,
	}

	crlBytes, err := MarshalCRL(template, issuer, issuerKey)
	if err != nil {
		t.Fatalf("failed to create CRL: %v", err)
	}
	return crlBytes
}
