using App.Legacy;
using App.Service;
using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("orders")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _svc;

    public OrdersController(IOrderService svc)
    {
        _svc = svc;
    }

    [HttpGet("{id}")]
    public IActionResult Show()
    {
        return Ok(_svc.Fetch(Request.Query["seat"].ToString()));
    }
}
