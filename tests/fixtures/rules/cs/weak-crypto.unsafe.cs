using System.Security.Cryptography;

public class Digest
{
    public byte[] Run(string value)
    {
        using var hash = MD5.Create();
        return hash.ComputeHash(System.Text.Encoding.UTF8.GetBytes(value));
    }
}
