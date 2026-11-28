using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Api;

[ApiController]
[Route("api/tools")]
public class ToolsController : ControllerBase
{
    [HttpGet("version")]
    public IActionResult Version()
    {
        var tool = Request.Query["tool"];
        var process = Process.Start("uname");
        return Ok($"{tool} ran as {process?.Id}");
    }
}
