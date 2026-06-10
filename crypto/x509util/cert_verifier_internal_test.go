// Copyright (c) 2026, Loïc Sikidi
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package x509util

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"testing"
)

func TestNewTrustChecker(t *testing.T) {
	cfg := VerifierConfig{}
	tc, err := NewCertVerifier(cfg)
	if err != nil {
		t.Fatalf("NewTrustChecker failed: %v", err)
	}

	if tc.maxDepth != 10 {
		t.Errorf("expected maxDepth=10, got %d", tc.maxDepth)
	}
	if tc.downloader.timeout != DefaultDownloadTimeout {
		t.Errorf("expected timeout=%v, got %v", DefaultDownloadTimeout, tc.downloader.timeout)
	}
}

func TestCheckRevocation_FullChain(t *testing.T) {
	tests := []struct {
		name              string
		revokedLeafSerial *big.Int
		revokedIntSerial  *big.Int
		expectError       error
		expectedCRLCount  int
	}{
		{
			name:             "no revocation",
			expectedCRLCount: 2,
		},
		{
			name:              "leaf revoked",
			revokedLeafSerial: big.NewInt(100),
			expectError:       ErrCertificateRevoked,
			expectedCRLCount:  1,
		},
		{
			name:             "intermediate revoked",
			revokedIntSerial: big.NewInt(2),
			expectError:      ErrCertificateRevoked,
			expectedCRLCount: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root, rootKey := createRootCA(t, certOptions{
				keyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			})
			intermediate, intKey := createIntermediateCA(t, root, rootKey, certOptions{
				keyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
				crlDistributionPoints: []string{"http://example.com/crl-int"},
			})
			leaf := createLeafCert(t, intermediate, intKey, certOptions{
				serialNumber:          100,
				crlDistributionPoints: []string{"http://example.com/crl-leaf"},
			})

			var rootCRLBytes []byte
			if tt.revokedIntSerial != nil {
				rootCRLBytes = createCRL(t, root, rootKey, tt.revokedIntSerial)
			} else {
				rootCRLBytes = createCRL(t, root, rootKey)
			}

			var intCRLBytes []byte
			if tt.revokedLeafSerial != nil {
				intCRLBytes = createCRL(t, intermediate, intKey, tt.revokedLeafSerial)
			} else {
				intCRLBytes = createCRL(t, intermediate, intKey)
			}

			mockClient := &mockHTTPClient{
				responses: map[string][]byte{
					"http://example.com/crl-int":  rootCRLBytes,
					"http://example.com/crl-leaf": intCRLBytes,
				},
			}

			cfg := VerifierConfig{HttpClient: mockClient}
			tc, err := NewCertVerifier(cfg)
			if err != nil {
				t.Fatalf("NewCertVerifier failed: %v", err)
			}

			revCfg := RevocationConfig{
				Chain:     []*x509.Certificate{leaf, intermediate, root},
				FullChain: true,
			}

			err = tc.Verify(context.Background(), leaf, revCfg)
			if !errors.Is(err, tt.expectError) {
				t.Errorf("expected error %v, got %v", tt.expectError, err)
			}

			if len(mockClient.requestedURLs) != tt.expectedCRLCount {
				t.Errorf("expected %d CRL requests, got %d", tt.expectedCRLCount, len(mockClient.requestedURLs))
			}
		})
	}
}
