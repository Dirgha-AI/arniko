import java.security.MessageDigest;

public class Sha256Digest {
    MessageDigest digest() throws Exception {
        return MessageDigest.getInstance("SHA-256");
    }
}
