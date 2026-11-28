package modern

import java.security.MessageDigest
import javax.crypto.Cipher

fun fingerprint(body: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(body)

fun cipher(): Cipher = Cipher.getInstance("AES/GCM/NoPadding")
