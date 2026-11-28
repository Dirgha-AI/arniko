using App.Beta;
using App.Alpha;
using Microsoft.AspNetCore.Mvc;

namespace App.Api;

[ApiController]
[Route("paint")]
public class PaintController : ControllerBase
{
    private readonly IPainter _painter;

    public PaintController(IPainter painter)
    {
        _painter = painter;
    }

    [HttpGet("run")]
    public IActionResult Run()
    {
        return Ok(_painter.Paint(Request.Query["path"].ToString()));
    }
}
