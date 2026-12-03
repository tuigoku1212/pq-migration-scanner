// Synthetic fixture: JCA and Bouncy Castle. Never compiled.
import java.security.KeyPairGenerator;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

class Keys {
    void run() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA"); // expect: java.jca rsa unknown
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC", "BC"); // expect: java.jca ec unknown
        Signature sig = Signature.getInstance("SHA256withECDSA"); // expect: java.jca ecdsa signature
        KeyAgreement ka = KeyAgreement.getInstance("ECDH"); // expect: java.jca ecdh key-exchange
        Cipher oaep = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"); // expect: java.jca rsa key-exchange
        KeyPairGenerator kem = KeyPairGenerator.getInstance("ML-KEM-768"); // expect: pq.in-use ml-kem key-exchange
        Cipher aes = Cipher.getInstance("AES/GCM/NoPadding");
        var signer = new org.bouncycastle.crypto.signers.Ed25519Signer(); // expect: java.bouncycastle eddsa signature
        String alg = "RS256"; // expect: jose.alg rsa signature
        // KeyAgreement.getInstance("DH") in a comment is not a finding
    }

    // Algorithm names that reach getInstance through a field or registry.
    static final String KEY_ALG = "RSA"; // expect: java.jca rsa unknown
    static final String SIG_ALG = "SHA384withECDSA"; // expect: java.jca ecdsa signature
    static final String AGREEMENT = "X25519"; // expect: java.jca xdh key-exchange
    static final String NOT_AN_ALGORITHM = "rsa-notes";
}
