import javax.crypto.Cipher;

public class CbcCipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("AES/CBC/PKCS5Padding");
    }
}
