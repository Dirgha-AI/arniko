using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Bench.Data;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    [HttpGet("count")]
    public IActionResult Count()
    {
        var table = Request.Query["table"];
        var command = new SqlCommand("SELECT COUNT(*) FROM Orders");
        return Ok($"{command.ExecuteScalar()} rows in Orders, asked for {table}");
    }
}
