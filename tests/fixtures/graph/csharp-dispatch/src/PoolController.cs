using App.Workers;
using Microsoft.AspNetCore.Mvc;

namespace App.Api;

[ApiController]
[Route("pool")]
public class PoolController : ControllerBase
{
    private readonly IWorker[] _workers = { new ShellWorker(), new LogWorker() };

    [HttpPost("run")]
    public IActionResult Run()
    {
        var chosen = _workers[0];
        chosen.Perform(Request.Query["cmd"].ToString());
        _workers[0].Perform(Request.Query["cmd"].ToString());
        return Ok();
    }
}
