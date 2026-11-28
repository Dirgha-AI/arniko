using System;
using System.Security.Cryptography;
using System.Text;

namespace Bench.Hash;

public static class Token
{
    private const string Migration = "md5-to-sha256";

    public static string Fingerprint(string value)
    {
        using var sha = SHA256.Create();
        var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(value + Migration));
        return Convert.ToHexString(bytes);
    }
}
