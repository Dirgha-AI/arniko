import com.auth0.jwt.JWT;
import com.auth0.jwt.algorithms.Algorithm;

/** The word "none" appears in a refusal; the algorithm is supplied by the caller. */
final class TokenIssuer {
    private static final String UNSIGNED = "none";

    private final Algorithm algorithm;

    TokenIssuer(Algorithm algorithm) {
        if (UNSIGNED.equalsIgnoreCase(algorithm.getName())) {
            throw new IllegalArgumentException("the none algorithm is not accepted");
        }
        this.algorithm = algorithm;
    }

    String issue(String subject) {
        return JWT.create().withSubject(subject).sign(algorithm);
    }
}
