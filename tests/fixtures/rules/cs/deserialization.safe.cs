using System.Text.Json;
using Microsoft.AspNetCore.Mvc;

public class LoadController : ControllerBase
{
    public object Load()
    {
        var body = Request.Form["payload"];
        return JsonSerializer.Deserialize<Order>(body);
    }
}
