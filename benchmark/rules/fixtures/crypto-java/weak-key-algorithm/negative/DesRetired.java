import javax.crypto.KeyGenerator;
import java.util.Properties;

/** The algorithm comes from configuration, and the retired name is a field only. */
public class DesRetired {
    private static final String RETIRED = "DES";

    KeyGenerator generator(Properties config) throws Exception {
        return KeyGenerator.getInstance(config.getProperty("keyAlgorithm", "AES"));
    }

    String retired() {
        return RETIRED + " (retired 2019)";
    }
}
