import java.util.Base64;
import javax.crypto.spec.SecretKeySpec;

final class KeyMaterial {
    SecretKeySpec key() {
        String encoded = System.getenv("ARNIKO_AES_KEY");
        if (encoded == null || encoded.isEmpty()) {
            throw new IllegalStateException("ARNIKO_AES_KEY is not set");
        }
        return new SecretKeySpec(Base64.getDecoder().decode(encoded), "AES");
    }
}
