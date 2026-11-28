using App.Jobs;
using Microsoft.AspNetCore.Mvc;

namespace App.Api;

[ApiController]
[Route("jobs")]
public class JobController : ControllerBase
{
    private readonly Job _job = new Job();

    [HttpGet("run")]
    public IActionResult Run()
    {
        return Ok(_job.Run(Request.Query["path"].ToString()));
    }
}
