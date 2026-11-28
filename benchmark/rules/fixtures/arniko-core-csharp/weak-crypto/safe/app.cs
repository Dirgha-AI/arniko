using System;
using System.Security.Cryptography;
using System.Text;

namespace Bench.Hash;

public static class Token
{
    public static string Fingerprint(string value)
    {
        using var sha = SHA256.Create();
        var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes);
    }
}
