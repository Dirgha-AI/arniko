using System.Text.Json;
using Microsoft.AspNetCore.Mvc;

namespace Bench.State;

[ApiController]
[Route("api/state")]
public class StateController : ControllerBase
{
    [HttpPost("restore")]
    public IActionResult Restore()
    {
        var body = Request.Form["state"].ToString();
        var defaults = JsonSerializer.Deserialize<CartState>("{\"Items\":0}");
        return Ok(new { defaults, body });
    }
}

public class CartState
{
    public int Items { get; set; }
}
