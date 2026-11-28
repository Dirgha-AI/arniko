import java.security.SecureRandom;
import javax.crypto.spec.GCMParameterSpec;

/** The string is a label for the mode, not a nonce; the nonce is random. */
final class GcmTransport {
    private static final int TAG_BITS = 128;
    private static final String MODE_LABEL = "GCM/NoPadding";

    GCMParameterSpec spec() {
        byte[] nonce = new byte[12];
        new SecureRandom().nextBytes(nonce);
        return new GCMParameterSpec(TAG_BITS, nonce);
    }

    String mode() {
        return MODE_LABEL;
    }
}
