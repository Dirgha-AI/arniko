using System;

public class Settings
{
    private readonly string _apiKey = Environment.GetEnvironmentVariable("API_KEY") ?? "";
}
