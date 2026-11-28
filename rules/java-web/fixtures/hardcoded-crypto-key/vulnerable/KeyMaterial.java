import javax.crypto.spec.SecretKeySpec;

final class KeyMaterial {
    SecretKeySpec key() {
        return new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
    }
}
