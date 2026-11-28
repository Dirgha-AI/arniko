
package fixtures;

import java.util.Random;

public class RememberMe {
    static String token() {
        return Long.toHexString(new Random().nextLong());
    }
}
