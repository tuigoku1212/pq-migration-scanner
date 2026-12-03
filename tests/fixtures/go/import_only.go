// Synthetic fixture: crypto/rsa used only through its types. Never compiled.
package fixture

import "crypto/rsa" // expect: go.import rsa unknown

func size(k *rsa.PublicKey) int { return k.Size() }
