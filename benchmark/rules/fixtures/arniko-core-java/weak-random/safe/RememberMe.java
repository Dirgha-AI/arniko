
package fixtures;

import java.security.SecureRandom;

public class RememberMe {
    private static final SecureRandom RANDOM = new SecureRandom();

    static String token() {
        return Long.toHexString(RANDOM.nextLong());
    }
}
