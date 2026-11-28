package legacy

import java.security.MessageDigest
import javax.crypto.Cipher

object Legacy {
  def fingerprint(body: Array[Byte]): Array[Byte] = MessageDigest.getInstance("SHA-1").digest(body)

  def cipher: Cipher = Cipher.getInstance("DESede")
}
