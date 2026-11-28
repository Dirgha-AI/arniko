import com.auth0.jwt.algorithms.Algorithm;
import java.security.KeyStore;
import javax.crypto.SecretKey;

/** The literal is the alias of a key in the keystore, not the key. */
final class SecretConfig {
    private static final String KEY_ALIAS = "jwt-signing";

    Algorithm algorithm(KeyStore keystore, char[] password) throws Exception {
        SecretKey key = (SecretKey) keystore.getKey(KEY_ALIAS, password);
        return Algorithm.HMAC256(key.getEncoded());
    }
}
