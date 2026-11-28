using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

public class LoadController : ControllerBase
{
    public object Load()
    {
        var body = Request.Form["payload"].ToString();
        return Restore(body);
    }

    private object Restore(string body)
    {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(new System.IO.MemoryStream(System.Text.Encoding.UTF8.GetBytes(body)));
    }
}
