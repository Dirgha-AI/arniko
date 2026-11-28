import java.security.Signature;

/** The deprecated pairing is named in a migration note, not requested. */
public class Ed25519Signature {
    Signature signer() throws Exception {
        return Signature.getInstance("Ed25519");
    }

    String note() {
        return "replaced SHA1withRSA in 2024";
    }
}
