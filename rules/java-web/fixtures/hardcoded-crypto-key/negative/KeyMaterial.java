import javax.crypto.spec.SecretKeySpec;

/** The literal is the algorithm name; the key arrives as an argument. */
final class KeyMaterial {
    private static final String KEY_ALGORITHM = "AES";

    SecretKeySpec wrap(byte[] raw) {
        return new SecretKeySpec(raw, KEY_ALGORITHM);
    }
}
