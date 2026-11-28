package modern

import java.security.MessageDigest
import javax.crypto.Cipher

object Modern {
  def fingerprint(body: Array[Byte]): Array[Byte] = MessageDigest.getInstance("SHA-256").digest(body)

  def cipher: Cipher = Cipher.getInstance("AES/GCM/NoPadding")
}
