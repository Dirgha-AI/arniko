using App.Service;
using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("api/[controller]")]
public class OrdersController : ControllerBase
{
    private readonly IOrderService _svc;

    public OrdersController(IOrderService svc)
    {
        _svc = svc;
    }

    [HttpGet("{id}")]
    public IActionResult Show(string id)
    {
        var rows = _svc.Fetch(id);
        return Ok(rows);
    }

    [HttpPost("run")]
    public IActionResult Run()
    {
        _svc.Execute(Request.Query["cmd"]);
        return Ok();
    }
}
