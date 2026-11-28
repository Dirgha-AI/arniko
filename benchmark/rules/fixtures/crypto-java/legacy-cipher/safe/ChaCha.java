import javax.crypto.Cipher;

public class ChaCha {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("ChaCha20-Poly1305");
    }
}
