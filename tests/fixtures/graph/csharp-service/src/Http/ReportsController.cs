using App.Service;
using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("reports")]
public class ReportsController : ControllerBase
{
    private readonly IOrderService _svc;

    public ReportsController(IOrderService svc)
    {
        this._svc = svc;
    }

    [HttpGet("explicit")]
    public IActionResult Explicit() => Ok(this._svc.Fetch(Request.Query["seat"].ToString()));

    [HttpGet("direct")]
    public IActionResult Direct() => Ok(new OrderService().Fetch(Request.Query["seat"].ToString()));
}
