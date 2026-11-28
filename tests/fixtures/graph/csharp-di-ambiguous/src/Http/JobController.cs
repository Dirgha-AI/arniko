using App.Service;
using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("job")]
public class JobController : ControllerBase
{
    private readonly IWorker _worker;

    public JobController(IWorker worker)
    {
        _worker = worker;
    }

    [HttpPost("run")]
    public IActionResult Run()
    {
        _worker.Perform(Request.Query["cmd"]);
        return Ok();
    }
}
