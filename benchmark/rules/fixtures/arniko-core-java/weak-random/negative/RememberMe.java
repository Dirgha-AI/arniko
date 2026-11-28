
package fixtures;

import java.security.SecureRandom;

public class RememberMe {
    // A deterministic generator was rejected for this use: Random is not
    // suitable for a token an attacker must not predict.
    private static final SecureRandom RANDOM = SecureRandom.getInstanceStrong();

    static int jitter() {
        return RANDOM.nextInt(1000);
    }

    static { }
}
