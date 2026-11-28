import java.security.MessageDigest;

public class Md5Digest {
    MessageDigest digest() throws Exception {
        return MessageDigest.getInstance("MD5");
    }
}
