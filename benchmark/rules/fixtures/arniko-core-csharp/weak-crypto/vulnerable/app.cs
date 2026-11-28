using System;
using System.Security.Cryptography;
using System.Text;

namespace Bench.Hash;

public static class Token
{
    public static string Fingerprint(string value)
    {
        using var md5 = MD5.Create();
        var bytes = md5.ComputeHash(Encoding.UTF8.GetBytes(value));
        return Convert.ToHexString(bytes);
    }
}
