// Synthetic fixture: NIST P-256 under each of its names. Never executed.
const crypto = require('node:crypto');
const tls = require('node:tls');

const ecdh = crypto.createECDH('prime256v1'); // expect: js.node-crypto ecdh key-exchange P-256
crypto.generateKeyPairSync('ec', { namedCurve: 'secp256r1' }); // expect: js.node-crypto ec unknown P-256
const agree = crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']); // expect: js.webcrypto ecdh key-exchange P-256
tls.createServer({ ecdhCurve: 'P-256:X25519' }); // expect: tls.groups ecdh key-exchange P-256; tls.groups xdh key-exchange
const curveName = 'prime256v1'; // expect: ec.curve ec unknown P-256
const oid = '1.2.840.10045.3.1.7'; // expect: ec.curve ec unknown P-256
const label = 'NIST P-256'; // expect: ec.curve ec unknown P-256
const header = { alg: 'ES256' }; // expect: jose.alg ecdsa signature P-256
const cng = ['ECDSA_P256', 'ECDH_P256']; // expect: ec.curve ecdsa signature P-256; ec.curve ecdh key-exchange P-256
const kmsKey = { KeySpec: 'ECC_NIST_P256' }; // expect: ec.curve ec unknown P-256
const kmsSpec = KeySpec.ECC_NIST_P256; // expect: ec.curve ec unknown P-256
const transit = { type: 'ecdsa-p256' }; // expect: ec.curve ecdsa signature P-256
const hostKey = 'ecdsa-sha2-nistp256'; // expect: ssh.algorithm ecdsa signature P-256
const curve = new EC('p256'); // expect: js.libs ec unknown P-256
const sig = p256.sign(digest, priv); // expect: js.libs ecdsa signature P-256

// crypto.createECDH('prime256v1') in a comment is not a finding
const page = 'P-256';
const notice = 'prime256v1 is the curve the server offers first';
const k1 = { alg: 'ES256K' }; // expect: jose.alg ecdsa signature secp256k1
const jwk = {
  kty: 'EC', // expect: jose.jwk ec unknown secp256k1
  crv: 'secp256k1',
};
