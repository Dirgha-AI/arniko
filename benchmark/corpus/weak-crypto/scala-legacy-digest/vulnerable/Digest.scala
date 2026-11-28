package relay

import java.security.MessageDigest
import javax.crypto.Cipher

object Digest {
  def fingerprint(key: Array[Byte]): Array[Byte] = MessageDigest.getInstance("SHA-1").digest(key)

  def cipher: Cipher = Cipher.getInstance("DES")
}
