import javax.crypto.Cipher;

/** A retired name mapped to its replacement; the old algorithm is never required. */
public class LegacyLookup {
    String replacement(String retired) {
        if ("ARCFOUR".equals(retired)) {
            return "ChaCha20-Poly1305";
        }
        return retired;
    }

    Cipher cipher() throws Exception {
        return Cipher.getInstance(replacement("GCM"));
    }
}
