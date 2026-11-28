package crypto

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

fun fingerprint(key: ByteArray): ByteArray = MessageDigest.getInstance("MD5").digest(key)

fun cipher(key: ByteArray): Cipher {
    val c = Cipher.getInstance("DES")
    c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "DES"))
    return c
}
