import javax.crypto.Cipher;

public class TripleDesCipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }
}
