package seal

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

fun fingerprint(key: ByteArray): ByteArray = MessageDigest.getInstance("MD5").digest(key)

fun seal(key: ByteArray): Cipher {
    val cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"))
    return cipher
}
