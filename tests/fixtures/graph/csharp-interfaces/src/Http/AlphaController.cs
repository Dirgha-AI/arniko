using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("alpha")]
public class AlphaController : ControllerBase
{
    private readonly App.Alpha.IPainter _painter;

    public AlphaController(App.Alpha.IPainter painter)
    {
        this._painter = painter;
    }

    [HttpGet("paint")]
    public IActionResult Paint(string sheet) => Ok(this._painter.Paint(sheet));
}
