using System.IO;
using System.Runtime.Serialization.Formatters.Binary;
using Microsoft.AspNetCore.Mvc;

namespace Bench.State;

[ApiController]
[Route("api/state")]
public class StateController : ControllerBase
{
    [HttpPost("restore")]
    public IActionResult Restore()
    {
        var body = Request.Body;
        var formatter = new BinaryFormatter();
        return Ok(formatter.Deserialize(body));
    }
}
