package crypto

import java.security.{MessageDigest, Signature}
import javax.crypto.Cipher
import javax.crypto.spec.{GCMParameterSpec, SecretKeySpec}

object Crypto {
  def fingerprint(key: Array[Byte]): Array[Byte] = MessageDigest.getInstance("SHA-256").digest(key)

  def cipher(key: Array[Byte], nonce: Array[Byte]): Cipher = {
    val c = Cipher.getInstance("AES/GCM/NoPadding")
    c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(128, nonce))
    c
  }

  def signer: Signature = Signature.getInstance("Ed25519")
}
