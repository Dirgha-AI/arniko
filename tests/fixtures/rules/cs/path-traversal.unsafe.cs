using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FileController : ControllerBase
{
    public string Read()
    {
        var name = Request.Query["file"];
        return File.ReadAllText(name);
    }
}
