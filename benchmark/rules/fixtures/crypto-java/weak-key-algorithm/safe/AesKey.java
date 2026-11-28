import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

public class AesKey {
    SecretKey key() throws Exception {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }
}
