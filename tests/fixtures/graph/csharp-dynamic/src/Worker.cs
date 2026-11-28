using System;
using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace App.Dynamic;

[ApiController]
[Route("dyn")]
public class Worker : ControllerBase
{
    private static readonly Action<string> Launch = Run;
    private static readonly Action<string> _launch = Run;

    [HttpPost("run")]
    public IActionResult Go()
    {
        Launch(Request.Query["cmd"].ToString());
        Launch.Invoke(Request.Query["cmd"].ToString());
        this._launch.Invoke(Request.Query["cmd"].ToString());
        this.Launch(Request.Query["cmd"].ToString());
        return Ok();
    }

    private static void Run(string command)
    {
        Process.Start("sh", "-c " + command);
    }
}
