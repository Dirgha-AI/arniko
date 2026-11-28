import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class DesKey {
    SecretKey key() throws Exception {
        return KeyGenerator.getInstance("DES").generateKey();
    }
}
