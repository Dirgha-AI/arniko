using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("paint")]
public class PaintController : ControllerBase
{
    private readonly App.Delta.IPainter _painter;

    public PaintController(App.Delta.IPainter painter)
    {
        this._painter = painter;
    }

    [HttpGet("run")]
    public IActionResult Run(string sheet) => Ok(this._painter.Paint(sheet));
}
