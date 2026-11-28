import java.security.MessageDigest;

public class WeakCryptoSafe {
    public byte[] fingerprint(byte[] value) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(value);
    }
}
