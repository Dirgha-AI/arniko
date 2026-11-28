import com.auth0.jwt.algorithms.Algorithm;

final class SecretConfig {
    Algorithm algorithm() {
        String secret = System.getenv("JWT_SECRET");
        if (secret == null || secret.length() < 32) {
            throw new IllegalStateException("JWT_SECRET must hold at least 32 characters");
        }
        return Algorithm.HMAC256(secret);
    }
}
