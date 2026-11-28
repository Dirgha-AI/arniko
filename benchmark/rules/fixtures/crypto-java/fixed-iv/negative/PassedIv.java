import javax.crypto.spec.IvParameterSpec;

public class PassedIv {
    IvParameterSpec spec(byte[] iv) {
        return new IvParameterSpec(iv, 0, 16);
    }
}
