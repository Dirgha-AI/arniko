import javax.crypto.Cipher;

public class EcbCipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("AES/ECB/PKCS5Padding");
    }
}
