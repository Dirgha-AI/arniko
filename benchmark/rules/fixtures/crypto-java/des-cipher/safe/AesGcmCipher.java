import javax.crypto.Cipher;

public class AesGcmCipher {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }
}
