// Copyright (c) 2026, Loïc Sikidi
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package keyutil

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"testing"
)

func TestEqual(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}
	rsaPub := &rsaPriv.PublicKey

	rsaPriv2, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate second RSA key: %v", err)
	}
	rsaPub2 := &rsaPriv2.PublicKey

	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA key: %v", err)
	}
	ecdsaPub := &ecdsaPriv.PublicKey

	ecdsaPriv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate second ECDSA key: %v", err)
	}
	ecdsaPub2 := &ecdsaPriv2.PublicKey

	ed25519Pub, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate Ed25519 key: %v", err)
	}

	ed25519Pub2, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate second Ed25519 key: %v", err)
	}

	symKey := []byte("symmetric-key-data")

	tests := []struct {
		name string
		x    any
		y    any
		want bool
	}{
		// Ed25519 PublicKey
		{
			name: "ed25519 public keys equal",
			x:    ed25519Pub,
			y:    ed25519Pub,
			want: true,
		},
		{
			name: "ed25519 public keys different",
			x:    ed25519Pub,
			y:    ed25519Pub2,
			want: false,
		},
		// Ed25519 PrivateKey
		{
			name: "ed25519 private keys equal",
			x:    ed25519Priv,
			y:    ed25519Priv,
			want: true,
		},
		// ECDSA PublicKey
		{
			name: "ecdsa public keys equal",
			x:    ecdsaPub,
			y:    ecdsaPub,
			want: true,
		},
		{
			name: "ecdsa public keys different",
			x:    ecdsaPub,
			y:    ecdsaPub2,
			want: false,
		},
		// ECDSA PrivateKey
		{
			name: "ecdsa private keys equal",
			x:    ecdsaPriv,
			y:    ecdsaPriv,
			want: true,
		},
		// RSA PublicKey
		{
			name: "rsa public keys equal",
			x:    rsaPub,
			y:    rsaPub,
			want: true,
		},
		{
			name: "rsa public keys different",
			x:    rsaPub,
			y:    rsaPub2,
			want: false,
		},
		// RSA PrivateKey
		{
			name: "rsa private keys equal",
			x:    rsaPriv,
			y:    rsaPriv,
			want: true,
		},
		// Symmetric keys ([]byte)
		{
			name: "symmetric keys equal",
			x:    symKey,
			y:    symKey,
			want: true,
		},
		{
			name: "symmetric keys different",
			x:    symKey,
			y:    []byte("different-key"),
			want: false,
		},
		// Type mismatches
		{
			name: "type mismatch ed25519 vs rsa",
			x:    ed25519Pub,
			y:    rsaPub,
			want: false,
		},
		{
			name: "type mismatch ecdsa vs byte slice",
			x:    ecdsaPub,
			y:    symKey,
			want: false,
		},
		{
			name: "unsupported type",
			x:    "string-key",
			y:    "string-key",
			want: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := Equal(tt.x, tt.y)
			if got != tt.want {
				t.Errorf("Equal() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPublic(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	ecdsaPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ECDSA key: %v", err)
	}

	_, ed25519Priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate Ed25519 key: %v", err)
	}

	tests := []struct {
		name    string
		priv    crypto.PrivateKey
		wantTyp any
		wantErr bool
	}{
		{
			name:    "rsa private key",
			priv:    rsaPriv,
			wantTyp: (*rsa.PublicKey)(nil),
			wantErr: false,
		},
		{
			name:    "ecdsa private key",
			priv:    ecdsaPriv,
			wantTyp: (*ecdsa.PublicKey)(nil),
			wantErr: false,
		},
		{
			name:    "ed25519 private key",
			priv:    ed25519Priv,
			wantTyp: (ed25519.PublicKey)(nil),
			wantErr: false,
		},
		{
			name:    "unsupported key type",
			priv:    []byte("not-a-key"),
			wantTyp: nil,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Public(tt.priv)
			if (err != nil) != tt.wantErr {
				t.Errorf("Public() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !tt.wantErr {
				switch tt.wantTyp.(type) {
				case *rsa.PublicKey:
					if _, ok := got.(*rsa.PublicKey); !ok {
						t.Errorf("Public() returned type %T, want *rsa.PublicKey", got)
					}
				case *ecdsa.PublicKey:
					if _, ok := got.(*ecdsa.PublicKey); !ok {
						t.Errorf("Public() returned type %T, want *ecdsa.PublicKey", got)
					}
				case ed25519.PublicKey:
					if _, ok := got.(ed25519.PublicKey); !ok {
						t.Errorf("Public() returned type %T, want ed25519.PublicKey", got)
					}
				}
			}
		})
	}
}

func TestMustPublic(t *testing.T) {
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate RSA key: %v", err)
	}

	t.Run("valid key", func(t *testing.T) {
		pub := MustPublic(rsaPriv)
		if _, ok := pub.(*rsa.PublicKey); !ok {
			t.Errorf("MustPublic() returned type %T, want *rsa.PublicKey", pub)
		}
	})

	t.Run("invalid key panics", func(t *testing.T) {
		defer func() {
			if r := recover(); r == nil {
				t.Errorf("MustPublic() did not panic")
			}
		}()
		MustPublic([]byte("not-a-key"))
	})
}
