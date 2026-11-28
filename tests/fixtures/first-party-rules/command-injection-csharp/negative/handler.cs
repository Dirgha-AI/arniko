using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : ControllerBase
{
    public string Run()
    {
        var command = Request.Query["cmd"].ToString();
        Process.Start("uptime");
        return command;
    }
}
