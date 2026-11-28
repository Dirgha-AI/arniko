import java.security.SecureRandom;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

final class NullCipherTransport {
    private final SecretKeySpec key;

    NullCipherTransport(SecretKeySpec key) {
        this.key = key;
    }

    byte[] seal(byte[] sessionPayload) throws Exception {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(128, nonce));
        return cipher.doFinal(sessionPayload);
    }
}
