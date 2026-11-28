import javax.crypto.spec.IvParameterSpec;

public class FixedIv {
    IvParameterSpec spec() {
        return new IvParameterSpec(new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0});
    }
}
