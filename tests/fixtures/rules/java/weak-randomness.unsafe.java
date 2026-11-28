package auth;

import java.util.Random;

public class Reset {
    public static String resetCode() {
        Random random = new Random();
        int resetCode = random.nextInt(900000);
        return Integer.toString(resetCode);
    }
}
