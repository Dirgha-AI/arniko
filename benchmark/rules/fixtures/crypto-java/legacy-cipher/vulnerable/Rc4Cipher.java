import javax.crypto.Cipher;

public class Rc4Cipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("ARCFOUR");
    }
}
