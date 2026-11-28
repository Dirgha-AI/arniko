using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

public class LoadController : ControllerBase
{
    public object Load()
    {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(Request.Form["payload"]);
    }
}
