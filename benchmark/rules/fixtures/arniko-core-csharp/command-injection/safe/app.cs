using System.Collections.Generic;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Api;

[ApiController]
[Route("api/tools")]
public class ToolsController : ControllerBase
{
    private static readonly Dictionary<string, string> Tools = new()
    {
        ["ping"] = "ping",
        ["traceroute"] = "traceroute",
    };

    [HttpPost("ping")]
    public IActionResult Ping()
    {
        var requested = Request.Query["tool"].ToString();
        var allowed = Tools[requested];
        var process = Process.Start(allowed, "-c 1 127.0.0.1");
        return Ok(process?.Id);
    }
}
