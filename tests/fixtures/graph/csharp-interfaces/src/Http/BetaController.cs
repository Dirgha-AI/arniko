using App.Beta;
using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("beta")]
public class BetaController : ControllerBase
{
    private readonly IPainter _painter;

    public BetaController(IPainter painter)
    {
        this._painter = painter;
    }

    [HttpGet("paint")]
    public IActionResult Paint(string sheet) => Ok(this._painter.Paint(sheet));
}
