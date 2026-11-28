/**
 * The class name is in the source and no cipher is created. A rule that
 * greps for "NullCipher" reports this file; the defect is not here.
 */
final class NullCipherTransport {
    private static final String ALGORITHM = "AES/GCM/NoPadding";
    private static final String REJECTED = "NullCipher";

    String algorithm() {
        if (REJECTED.equals(ALGORITHM)) {
            throw new IllegalStateException("NullCipher is not permitted in this service");
        }
        return ALGORITHM;
    }
}
