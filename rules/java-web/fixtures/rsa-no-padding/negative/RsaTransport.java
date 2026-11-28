import java.util.Set;
import javax.crypto.Cipher;

/** The transformation is named in a refusal, never handed to a Cipher. */
final class RsaTransport {
    private static final Set<String> REJECTED = Set.of("RSA/ECB/NoPadding", "RSA/None/PKCS1Padding");

    static String choose(String requested) {
        if (REJECTED.contains(requested)) {
            throw new IllegalArgumentException("unpadded RSA is not accepted");
        }
        return "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    }

    byte[] seal(byte[] plaintext, java.security.PublicKey publicKey) throws Exception {
        Cipher cipher = Cipher.getInstance(choose("RSA/ECB/OAEPWithSHA-256AndMGF1Padding"));
        cipher.init(Cipher.ENCRYPT_MODE, publicKey);
        return cipher.doFinal(plaintext);
    }
}
