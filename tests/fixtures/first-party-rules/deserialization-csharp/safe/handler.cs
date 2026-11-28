using System.Text.Json;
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
        return JsonSerializer.Deserialize<OrderDto>(body) ?? new OrderDto();
    }
}

public class OrderDto
{
    public string Seat { get; set; } = "";
}
