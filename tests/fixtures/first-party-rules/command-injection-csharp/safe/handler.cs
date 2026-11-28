using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : ControllerBase
{
    public void Run()
    {
        Execute("uptime");
    }

    private void Execute(string command)
    {
        Process.Start("sh", "-c " + command);
    }
}
