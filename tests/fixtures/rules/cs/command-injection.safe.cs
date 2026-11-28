using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

public class HandlerController : ControllerBase
{
    public void Run()
    {
        Process.Start("uptime");
    }
}
