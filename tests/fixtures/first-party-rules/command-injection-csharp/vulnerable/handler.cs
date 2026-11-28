using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : ControllerBase
{
    public void Run()
    {
        var command = Request.Query["cmd"];
        Execute(command.ToString());
    }

    private void Execute(string command)
    {
        Process.Start("sh", "-c " + command);
    }
}
