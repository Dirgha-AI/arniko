import java.security.MessageDigest;

public class WeakCryptoUnsafe {
    public byte[] fingerprint(byte[] value) throws Exception {
        return MessageDigest.getInstance("MD5").digest(value);
    }
}
