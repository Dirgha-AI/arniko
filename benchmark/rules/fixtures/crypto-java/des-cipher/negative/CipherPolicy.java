import javax.crypto.Cipher;

/** The transformation comes from configuration, so no literal names DES here. */
public class CipherPolicy {
    Cipher cipher(String transformation) throws Exception {
        if (transformation.startsWith("DES")) {
            throw new IllegalArgumentException("DES is refused by platform policy");
        }
        return Cipher.getInstance(transformation);
    }
}
