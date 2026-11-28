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
        var body = new System.IO.StreamReader(Request.Body).ReadToEnd();
        var state = JsonSerializer.Deserialize<CartState>(body);
        return Ok(state);
    }
}

public class CartState
{
    public int Items { get; set; }
}
