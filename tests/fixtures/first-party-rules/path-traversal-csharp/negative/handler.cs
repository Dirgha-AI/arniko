using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FileController : ControllerBase
{
    public string Read()
    {
        var name = Request.Query["file"].ToString();
        var body = File.ReadAllText("/srv/reports/index.json");
        return body + name;
    }
}
