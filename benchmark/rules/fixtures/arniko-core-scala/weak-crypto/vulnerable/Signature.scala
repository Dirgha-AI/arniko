package crypto

import java.security.{MessageDigest, Signature}
import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

object Signature {
  def fingerprint(key: Array[Byte]): Array[Byte] = MessageDigest.getInstance("MD5").digest(key)

  def cipher(key: Array[Byte]): Cipher = {
    val c = Cipher.getInstance("DES")
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "DES"))
    c
  }

  def signer: Signature = Signature.getInstance("SHA1withRSA")
}
