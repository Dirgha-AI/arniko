using System.IO;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Files;

[ApiController]
[Route("api/files")]
public class FilesController : ControllerBase
{
    [HttpGet("index")]
    public IActionResult Index()
    {
        var wants = Request.Query["name"];
        var content = File.ReadAllText("/srv/invoices/index.json");
        return Ok($"{content} {wants}");
    }
}
