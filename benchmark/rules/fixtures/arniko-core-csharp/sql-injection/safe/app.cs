using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

namespace Bench.Data;

[ApiController]
[Route("api/orders")]
public class OrdersController : ControllerBase
{
    [HttpGet]
    public IActionResult Get()
    {
        var id = Request.Query["id"].ToString();
        var connection = new SqlConnection("Server=.;Database=shop");
        var command = new SqlCommand("SELECT * FROM Orders WHERE Id = @id", connection);
        command.Parameters.AddWithValue("@id", id);
        return Ok(command.ExecuteScalar());
    }
}
