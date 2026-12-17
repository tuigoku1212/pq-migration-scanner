// Synthetic fixture: WebCrypto and JOSE in TypeScript. Never executed.
import * as jose from 'jose';

export async function keys(): Promise<void> {
  const enc = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 3072, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, // expect: js.webcrypto rsa key-exchange
    true,
    ['encrypt', 'decrypt'],
  );
  const sig = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-384' }, true, ['sign']); // expect: js.webcrypto ecdsa signature P-384
  const agree = await crypto.subtle.generateKey({ name: 'X25519' }, true, ['deriveBits']); // expect: js.webcrypto xdh key-exchange
  const jwt = new jose.SignJWT({ sub: '1' }).setProtectedHeader({ alg: 'ES256' }); // expect: jose.alg ecdsa signature P-256
  const jwe = { alg: 'ECDH-ES+A256KW', enc: 'A256GCM' }; // expect: jose.alg ecdh key-exchange
  const pqJwk = { kty: 'AKP', alg: 'ML-DSA-65' }; // expect: pq.in-use ml-dsa signature
  const jwk = { kty: 'RSA', use: 'sig', n: '...', e: 'AQAB' }; // expect: jose.jwk rsa signature
  const hmac = { alg: 'HS256' };
}
