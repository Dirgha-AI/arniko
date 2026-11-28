using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;

public class DigestController : ControllerBase
{
    public byte[] Run()
    {
        var value = Request.Query["value"].ToString();
        return Digest(value);
    }

    private byte[] Digest(string value)
    {
        using var hash = SHA256.Create();
        return hash.ComputeHash(Encoding.UTF8.GetBytes(value));
    }
}
