namespace Bench.Config;

public static class Payments
{
    private const string ApiKey = "placeholder-set-in-config";

    public static string Endpoint(string id) => $"https://pay.example.test/{id}?key={ApiKey}";
}
