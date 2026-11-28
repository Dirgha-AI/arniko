import javax.crypto.Cipher;

public class AesCbcCipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");
    }
}
