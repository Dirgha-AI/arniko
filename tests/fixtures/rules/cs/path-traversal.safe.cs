using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FileController : ControllerBase
{
    public string Read()
    {
        var name = Request.Query["file"];
        var root = "/srv/reports";
        return File.ReadAllText(Path.Combine(root, Path.GetFileName(name)));
    }
}
