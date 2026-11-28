using Microsoft.Data.SqlClient;

namespace App.Service;

public interface IOrderService
{
    string Fetch(string seat);
}

public class OrderService : IOrderService
{
    public string Fetch(string seat)
    {
        var cmd = new SqlCommand("SELECT * FROM orders WHERE seat = '" + seat + "'");
        return cmd.ExecuteReader().ToString() ?? "";
    }
}
