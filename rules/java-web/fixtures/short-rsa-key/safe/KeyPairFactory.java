import java.security.KeyPair;
import java.security.KeyPairGenerator;

final class KeyPairFactory {
    KeyPair generate() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }
}
