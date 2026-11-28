public class HardcodedCredentialsSafe {
    private static final String DATABASE_PASSWORD = System.getenv("DATABASE_PASSWORD");
    private static final String STRIPE_API_KEY = System.getenv("STRIPE_API_KEY");
}
