package crypto

import java.security.MessageDigest

object Crypto {
  // Maps the digest name an old client sends onto the only one this build
  // accepts. The withdrawn names are refused rather than used.
  def digestFor(name: String): MessageDigest = name match {
    case "MD5" | "SHA1" => throw new IllegalArgumentException("withdrawn digest: use SHA-256")
    case "SHA256" => MessageDigest.getInstance("SHA-256")
    case other => throw new IllegalArgumentException(s"unsupported digest: $other")
  }
}
