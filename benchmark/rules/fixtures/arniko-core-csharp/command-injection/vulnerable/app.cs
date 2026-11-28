using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Api;

[ApiController]
[Route("api/tools")]
public class ToolsController : ControllerBase
{
    [HttpPost("ping")]
    public IActionResult Ping()
    {
        var host = Request.Query["host"].ToString();
        var info = new ProcessStartInfo("ping");
        info.Arguments = "-c 1 " + host;
        var process = Process.Start(info);
        return Ok(process?.Id);
    }
}
