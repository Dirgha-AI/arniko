import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;
import java.util.Date;

final class TokenIssuer {
    private final Algorithm algorithm;

    TokenIssuer() {
        String secret = System.getenv("JWT_SECRET");
        if (secret == null || secret.length() < 32) {
            throw new IllegalStateException("JWT_SECRET must hold at least 32 characters");
        }
        this.algorithm = Algorithm.HMAC256(secret);
    }

    String issue(String subject) {
        return JWT.create()
                .withSubject(subject)
                .withExpiresAt(new Date(System.currentTimeMillis() + 600_000L))
                .sign(algorithm);
    }
}
