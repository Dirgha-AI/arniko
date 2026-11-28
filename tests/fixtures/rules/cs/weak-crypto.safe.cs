using System.Security.Cryptography;

public class Digest
{
    public byte[] Run(string value)
    {
        using var hash = SHA256.Create();
        return hash.ComputeHash(System.Text.Encoding.UTF8.GetBytes(value));
    }
}
