// Synthetic fixture: Go TLS server and keys. Never compiled.
package fixture

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
)

func keys() {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 3072) // expect: go.stdlib rsa unknown
	digest := sha256.Sum256([]byte("msg"))
	_, _ = rsa.SignPSS(rand.Reader, rsaKey, 0, digest[:], nil) // expect: go.stdlib rsa signature
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, &rsaKey.PublicKey, []byte("k"), nil) // expect: go.stdlib rsa key-exchange
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: go.stdlib ecdsa signature; go.stdlib ec unknown
	_, _ = ecdsa.SignASN1(rand.Reader, ecKey, digest[:]) // expect: go.stdlib ecdsa signature
	// rsa.DecryptOAEP in a comment is not a finding
	_ = "rsa.DecryptPKCS1v15 in a string is not a finding"
}

func config() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}, // expect: go.tls-curve-preferences xdh key-exchange
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, // expect: go.tls ecdh key-exchange
			tls.TLS_RSA_WITH_AES_128_GCM_SHA256,         // expect: go.tls rsa key-exchange
			tls.TLS_AES_128_GCM_SHA256,
		},
	}
}
