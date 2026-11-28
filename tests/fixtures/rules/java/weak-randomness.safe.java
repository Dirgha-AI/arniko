package auth;

import java.security.SecureRandom;

public class Reset {
    private static final SecureRandom RANDOM = new SecureRandom();

    public static String resetCode() {
        int resetCode = RANDOM.nextInt(900000) + 100000;
        return Integer.toString(resetCode);
    }
}
