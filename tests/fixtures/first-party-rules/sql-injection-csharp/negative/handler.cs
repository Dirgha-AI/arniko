using System.Collections.Generic;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class OrderController : ControllerBase
{
    private static readonly Dictionary<string, string> Statements = new()
    {
        ["by-seat"] = "SELECT * FROM orders WHERE seat = @seat",
    };

    public object Show()
    {
        var key = Request.Query["view"].ToString();
        var cmd = new SqlCommand(Statements[key]);
        return cmd.ExecuteReader();
    }
}
