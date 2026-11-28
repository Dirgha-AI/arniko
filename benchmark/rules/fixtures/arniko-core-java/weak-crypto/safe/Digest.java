
package fixtures;

import java.security.MessageDigest;

public class Digest {
    static byte[] hash(byte[] input) throws Exception {
        return MessageDigest.getInstance("SHA-256").digest(input);
    }
}
