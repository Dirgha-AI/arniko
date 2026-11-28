import javax.crypto.Cipher;

/** DES: a 56-bit key is a search problem, not a secret. */
public class DesCipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("DES/CBC/PKCS5Padding");
    }
}
