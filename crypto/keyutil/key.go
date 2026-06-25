// Copyright (c) 2026, Loïc Sikidi
// All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package keyutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"fmt"
)

// Equal reports whether x and y are equal keys.
//
// For unsupported types, Equal returns false.
func Equal(x, y any) bool {
	switch xx := x.(type) {
	case ed25519.PublicKey:
		yy, ok := y.(ed25519.PublicKey)
		return ok && xx.Equal(yy)
	case ed25519.PrivateKey:
		yy, ok := y.(ed25519.PrivateKey)
		return ok && xx.Equal(yy)
	case *ecdsa.PublicKey:
		yy, ok := y.(*ecdsa.PublicKey)
		return ok && xx.Equal(yy)
	case *ecdsa.PrivateKey:
		yy, ok := y.(*ecdsa.PrivateKey)
		return ok && xx.Equal(yy)
	case *rsa.PublicKey:
		yy, ok := y.(*rsa.PublicKey)
		return ok && xx.Equal(yy)
	case *rsa.PrivateKey:
		yy, ok := y.(*rsa.PrivateKey)
		return ok && xx.Equal(yy)
	case []byte:
		// symmetric keys
		yy, ok := y.([]byte)
		return ok && bytes.Equal(xx, yy)
	default:
		return false
	}
}

// Public extracts the public key from a private key.
//
// Returns an error if the key type is not supported.
func Public(priv crypto.PrivateKey) (crypto.PublicKey, error) {
	switch k := priv.(type) {
	case crypto.Signer:
		return k.Public(), nil
	default:
		return nil, fmt.Errorf("unsupported key type: %T", priv)
	}
}

// MustPublic is like [Public] but panics if the key type is not supported.
func MustPublic(priv crypto.PrivateKey) crypto.PublicKey {
	pub, err := Public(priv)
	if err != nil {
		panic(err)
	}
	return pub
}
