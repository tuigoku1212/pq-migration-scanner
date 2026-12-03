// Synthetic fixture: golang.org/x/crypto/ssh client. Never compiled.
package fixture

import (
	gossh "golang.org/x/crypto/ssh"
)

func client(pemBytes []byte) *gossh.ClientConfig {
	signer, _ := gossh.ParsePrivateKey(pemBytes) // expect: go.x-crypto unspecified signature
	return &gossh.ClientConfig{
		Auth:              []gossh.AuthMethod{gossh.PublicKeys(signer)}, // expect: go.x-crypto unspecified signature
		HostKeyAlgorithms: []string{gossh.KeyAlgoED25519, gossh.KeyAlgoRSASHA256}, // expect: go.x-crypto eddsa signature; go.x-crypto rsa signature
		Config: gossh.Config{
			KeyExchanges: []string{"mlkem768x25519-sha256", "curve25519-sha256"}, // expect: pq.in-use hybrid-kem key-exchange; ssh.algorithm xdh key-exchange
		},
	}
}
