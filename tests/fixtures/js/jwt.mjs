// Synthetic fixture: jsonwebtoken. Never executed.
import jwt from 'jsonwebtoken';

const token = jwt.sign({ sub: '1' }, privateKey, { algorithm: 'RS256', expiresIn: '1h' }); // expect: jose.alg rsa signature
jwt.verify(token, publicKey, { algorithms: ['PS256', 'EdDSA'] }); // expect: jose.alg rsa signature; jose.alg eddsa signature
const hmac = jwt.sign({ sub: '1' }, 'shared-secret', { algorithm: 'HS256' });
console.log('RS256 tokens are rejected when the key is too short');
