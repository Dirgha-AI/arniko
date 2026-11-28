using System;

namespace Bench.Config;

public static class Payments
{
    private static readonly string ApiKey = Environment.GetEnvironmentVariable("PAYMENTS_API_KEY") ?? "";

    public static string Endpoint(string id) => $"https://pay.example.test/{id}?key={ApiKey}";
}
