using Microsoft.AspNetCore.Mvc;

namespace App.Http;

[ApiController]
[Route("gamma")]
public class GammaController : ControllerBase
{
    private readonly App.Gamma.IPainter _painter;

    public GammaController(App.Gamma.IPainter painter)
    {
        this._painter = painter;
    }

    [HttpGet("paint")]
    public IActionResult Paint(string sheet) => Ok(this._painter.Paint(sheet));
}
