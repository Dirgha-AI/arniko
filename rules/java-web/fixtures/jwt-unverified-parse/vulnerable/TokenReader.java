import com.auth0.jwt.JWT;
import com.auth0.jwt.interfaces.DecodedJWT;
import io.jsonwebtoken.Jwts;
import jakarta.servlet.http.HttpServletRequest;

final class TokenReader {
    String subjectFromAuth0(HttpServletRequest request) {
        DecodedJWT decoded = JWT.decode(request.getHeader("Authorization"));
        return decoded.getSubject();
    }

    String subjectFromJjwt(String token) {
        return Jwts.parser().parse(token).getPayload().getSubject();
    }
}
