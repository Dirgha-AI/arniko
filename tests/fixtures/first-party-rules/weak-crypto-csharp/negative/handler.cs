using System.Security.Cryptography;
using System.Text;

public class Digest
{
    // MD5 appears in the name of the migration this value is stored under; the
    // digest itself is SHA-256.
    private const string LegacyScheme = "MD5->SHA256";

    public byte[] Run(string value)
    {
        using var hash = SHA256.Create();
        return hash.ComputeHash(Encoding.UTF8.GetBytes(value + LegacyScheme));
    }
}
