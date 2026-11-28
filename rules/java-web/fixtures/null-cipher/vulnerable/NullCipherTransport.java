import java.nio.charset.StandardCharsets;
import javax.crypto.Cipher;
import javax.crypto.NullCipher;

final class NullCipherTransport {
    String seal(String sessionPayload) throws Exception {
        Cipher cipher = new NullCipher();
        byte[] sealed = cipher.doFinal(sessionPayload.getBytes(StandardCharsets.UTF_8));
        return new String(sealed, StandardCharsets.UTF_8);
    }
}
