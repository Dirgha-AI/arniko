import javax.crypto.Cipher;

/** The old transformation is named in a migration note and never selected. */
public class Migration {
    Cipher cipher() throws Exception {
        return Cipher.getInstance("AES/GCM/NoPadding");
    }

    String note() {
        return "migrated from DESede/CBC/PKCS5Padding to AES/GCM/NoPadding";
    }
}
