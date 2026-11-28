using System.Text;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

public class LoadController : ControllerBase
{
    public object Load()
    {
        var body = Request.Form["payload"].ToString();
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(new MemoryStream(Encoding.UTF8.GetBytes("AQID")));
    }
}
