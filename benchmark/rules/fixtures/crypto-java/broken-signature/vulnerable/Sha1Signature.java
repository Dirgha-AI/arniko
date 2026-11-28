import java.security.Signature;

public class Sha1Signature {
    Signature signer() throws Exception {
        return Signature.getInstance("SHA1withRSA");
    }
}
