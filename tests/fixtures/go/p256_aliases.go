// Synthetic fixture: NIST P-256 under each of its names. Never compiled.
package fixture

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/asn1"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/ssh"
)

var oidNamedCurveP256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 3, 1, 7} // expect: ec.curve ec unknown P-256

func curves() {
	signer, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader) // expect: go.stdlib ecdsa signature P-256
	priv, _ := ecdh.P256().GenerateKey(rand.Reader)               // expect: go.stdlib ecdh key-exchange P-256
	group := tls.CurveP256                                        // expect: go.tls ecdh key-exchange P-256
	scheme := tls.ECDSAWithP256AndSHA256                          // expect: go.tls ecdsa signature P-256
	method := jwt.SigningMethodES256                              // expect: go.jwt ecdsa signature P-256
	hostKey := ssh.KeyAlgoECDSA256                                // expect: go.x-crypto ecdsa signature P-256
	kex := ssh.KeyExchangeECDHP256                                // expect: go.x-crypto ecdh key-exchange P-256
	names := []string{"secp256r1", "prime256v1", "nistp256"}      // expect: ec.curve ec unknown P-256
	alg := kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256             // expect: ec.curve ecdsa signature P-256
	sshKex := []string{"ecdh-sha2-nistp256"}                      // expect: ssh.algorithm ecdh key-exchange P-256
	// elliptic.P256() in a comment is not a finding
	short := "P256"
	other := "brainpoolP256r1" // expect: ec.curve ec unknown brainpoolP256r1
}
