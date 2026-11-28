import java.security.Signature;

public class Sha256Signature {
    Signature signer() throws Exception {
        return Signature.getInstance("SHA256withRSA");
    }
}
