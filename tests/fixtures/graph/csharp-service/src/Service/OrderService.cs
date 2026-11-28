using System.Diagnostics;
using Microsoft.Data.SqlClient;

namespace App.Service;

public interface IOrderService
{
    string Fetch(string seat);
    void Execute(string command);
}

public class OrderService : IOrderService
{
    public string Fetch(string seat)
    {
        var cmd = new SqlCommand("SELECT * FROM orders WHERE seat = '" + seat + "'");
        return cmd.ExecuteReader().ToString() ?? "";
    }

    public void Execute(string command)
    {
        Process.Start("sh", "-c " + command);
    }

    public string Uptime()
    {
        return Process.Start("uptime")?.Id.ToString() ?? "";
    }
}
