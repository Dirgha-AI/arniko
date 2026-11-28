namespace Bench.Config;

public static class Payments
{
    private const string ApiKey = "pk_live_51H8xQ2bK9dZ4mN0p";

    public static string Endpoint(string id) => $"https://pay.example.test/{id}";
}
