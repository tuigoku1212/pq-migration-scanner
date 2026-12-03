// Synthetic fixture: Go code that already uses hybrid and pure ML-KEM. Never compiled.
package fixture

import (
	"crypto/mlkem"
	"crypto/tls"
)

var hybrid = &tls.Config{
	CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}, // expect: pq.in-use hybrid-kem key-exchange
}

func encapsulate() {
	dk, _ := mlkem.GenerateKey768() // expect: pq.in-use ml-kem key-exchange
	_ = dk
}
