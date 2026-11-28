import javax.crypto.Cipher;

/** The transformation arrives from configuration; only the refusal names ECB. */
public class EcbLine {
    Cipher cipher(String transformation) throws Exception {
        if (transformation.endsWith("/ECB/PKCS5Padding")) {
            throw new IllegalArgumentException("ECB is not an allowed transformation");
        }
        return Cipher.getInstance(transformation);
    }
}
