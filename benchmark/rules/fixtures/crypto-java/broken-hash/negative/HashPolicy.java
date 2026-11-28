import java.security.MessageDigest;

/** The digest is strong; the name refused by policy is a string, not an algorithm. */
public class HashPolicy {
    MessageDigest digest() throws Exception {
        return MessageDigest.getInstance("SHA-256");
    }

    boolean accepted(String name) {
        return !"MD5".equals(name);
    }
}
