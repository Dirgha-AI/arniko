import io.jsonwebtoken.Jwts;
import java.security.Key;
import java.util.Base64;

/**
 * The verified JJWT calls sit beside a base64 decode. A rule that greps for
 * "decode" or for ".parse(" reports this file.
 */
final class TokenReader {
    String subject(String token, Key key) {
        return Jwts.parser().setSigningKey(key).build().parseClaimsJws(token).getBody().getSubject();
    }

    byte[] segment(String token) {
        return Base64.getUrlDecoder().decode(token.split("\\.")[1]);
    }
}
