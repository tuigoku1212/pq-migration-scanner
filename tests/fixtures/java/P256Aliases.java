// Synthetic fixture: NIST P-256 under each of its names. Never compiled.
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;

class P256Aliases {
    void run(KeyPairGenerator kpg) throws Exception {
        kpg.initialize(new ECGenParameterSpec("secp256r1")); // expect: java.jca ec unknown P-256
        kpg.initialize(new ECGenParameterSpec("prime256v1")); // expect: java.jca ec unknown P-256
        kpg.initialize(new ECGenParameterSpec("NIST P-256")); // expect: java.jca ec unknown P-256
        var spec = ECNamedCurveTable.getParameterSpec("secp256r1"); // expect: ec.curve ec unknown P-256
        var oid = new ASN1ObjectIdentifier("1.2.840.10045.3.1.7"); // expect: ec.curve ec unknown P-256
        var sec = SECObjectIdentifiers.secp256r1; // expect: ec.curve ec unknown P-256
        var x9 = X9ObjectIdentifiers.prime256v1; // expect: ec.curve ec unknown P-256
        var jwk = new ECKeyGenerator(Curve.P_256).generate(); // expect: ec.curve ec unknown P-256
        var keySpec = KeySpec.ECC_NIST_P256; // expect: ec.curve ec unknown P-256
        var jws = JWSAlgorithm.ES256; // expect: java.jose ecdsa signature P-256
        var auth0 = Algorithm.ECDSA256(publicKey, privateKey); // expect: java.jose ecdsa signature P-256
        String hostKey = "ecdsa-sha2-nistp256"; // expect: ssh.algorithm ecdsa signature P-256
        // new ECGenParameterSpec("secp256r1") in a comment is not a finding
        String part = "P-256";
        var jwsK = JWSAlgorithm.ES256K; // expect: java.jose ecdsa signature secp256k1
        var auth0K = Algorithm.ECDSA256K(publicKey, privateKey); // expect: java.jose ecdsa signature secp256k1
    }
}
