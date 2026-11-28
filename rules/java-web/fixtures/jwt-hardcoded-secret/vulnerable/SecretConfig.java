import com.auth0.jwt.algorithms.Algorithm;

final class SecretConfig {
    Algorithm algorithm() {
        return Algorithm.HMAC256("change-me-in-production");
    }
}
