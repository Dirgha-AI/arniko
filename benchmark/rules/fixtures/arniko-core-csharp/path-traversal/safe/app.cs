using System.IO;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Files;

[ApiController]
[Route("api/files")]
public class FilesController : ControllerBase
{
    [HttpGet]
    public IActionResult Get()
    {
        var name = Path.GetFileName(Request.Query["name"].ToString());
        var content = File.ReadAllText("/srv/invoices/" + name);
        return Ok(content);
    }
}
