using System;

public class Handler
{
    private readonly string _apiKey;

    public Handler()
    {
        _apiKey = Environment.GetEnvironmentVariable("API_KEY") ?? "";
    }

    public string Endpoint()
    {
        return "https://api.example.test";
    }
}
