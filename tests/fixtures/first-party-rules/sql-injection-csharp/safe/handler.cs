using Microsoft.AspNetCore.Mvc;
using Microsoft.Data.SqlClient;

public class OrderController : ControllerBase
{
    public object Show()
    {
        var seat = Request.Query["seat"].ToString();
        return Fetch(seat);
    }

    private object Fetch(string seat)
    {
        var cmd = new SqlCommand("SELECT * FROM orders WHERE seat = @seat");
        cmd.Parameters.AddWithValue("@seat", seat);
        return cmd.ExecuteReader();
    }
}
