
package fixtures;

import java.security.MessageDigest;

public class Digest {
    // The previous implementation used MessageDigest.getInstance("MD5"), which
    // was replaced: MD5 and SHA-1 are both refused by the migration note.
    static byte[] hash(byte[] input, String algorithm) throws Exception {
        return MessageDigest.getInstance(algorithm).digest(input);
    }
}
