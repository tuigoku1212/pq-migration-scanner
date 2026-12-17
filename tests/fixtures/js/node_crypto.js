// Synthetic fixture: node:crypto usage. Never executed.
const crypto = require('node:crypto');
const tls = require('node:tls');

const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 3072 }); // expect: js.node-crypto rsa unknown
crypto.generateKeyPair('ec', { namedCurve: 'P-256' }, () => {}); // expect: js.node-crypto ec unknown P-256
const ed = crypto.generateKeyPairSync('ed25519'); // expect: js.node-crypto eddsa signature
const kem = crypto.generateKeyPairSync('ml-kem-768'); // expect: pq.in-use ml-kem key-exchange
const signer = crypto.createSign('RSA-SHA256'); // expect: js.node-crypto rsa signature
const verifier = crypto.createVerify('sha256'); // expect: js.node-crypto unspecified signature
const ecdh = crypto.createECDH('prime256v1'); // expect: js.node-crypto ecdh key-exchange P-256
const dh = crypto.getDiffieHellman('modp14'); // expect: js.node-crypto dh key-exchange
const wrapped = crypto.publicEncrypt(publicKey, Buffer.from('session key')); // expect: js.node-crypto rsa key-exchange
// crypto.createECDH('secp384r1') in a comment is not a finding
/* neither is crypto.publicEncrypt(key, data) in a block comment */
const label = 'createECDH() named in a string';
const digest = crypto.createHash('sha256').update('x').digest('hex');

tls.createServer({
  ecdhCurve: 'X25519:P-256', // expect: tls.groups xdh key-exchange; tls.groups ecdh key-exchange P-256
  ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:TLS_AES_128_GCM_SHA256', // expect: tls.cipher-suite ecdh key-exchange
});
