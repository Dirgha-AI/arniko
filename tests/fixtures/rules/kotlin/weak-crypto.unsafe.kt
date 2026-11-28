package legacy

import java.security.MessageDigest
import javax.crypto.Cipher

fun fingerprint(body: ByteArray): ByteArray = MessageDigest.getInstance("MD5").digest(body)

fun cipher(): Cipher = Cipher.getInstance("AES/ECB/PKCS5Padding")
