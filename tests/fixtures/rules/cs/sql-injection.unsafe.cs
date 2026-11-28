using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class OrderController : ControllerBase
{
    public object Show()
    {
        var table = Request.Query["table"];
        var cmd = new SqlCommand("SELECT * FROM " + table);
        return cmd.ExecuteReader();
    }
}
