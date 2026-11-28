using App.Base;
using Microsoft.AspNetCore.Mvc;

namespace App.Api;

[ApiController]
[Route("handler")]
public class HandlerController : ControllerBase
{
    private readonly HandlerBase _handler;

    public HandlerController(HandlerBase handler)
    {
        _handler = handler;
    }

    [HttpGet("run")]
    public IActionResult Run()
    {
        return Ok(_handler.Handle(Request.Query["seat"].ToString()));
    }
}
