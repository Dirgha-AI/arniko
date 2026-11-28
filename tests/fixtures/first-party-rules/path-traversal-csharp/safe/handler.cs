using System.IO;
using Microsoft.AspNetCore.Mvc;

public class FileController : ControllerBase
{
    public string Read()
    {
        var name = Request.Query["file"].ToString();
        return Load(name);
    }

    private string Load(string name)
    {
        return File.ReadAllText(Path.Combine("/srv/reports", Path.GetFileName(name)));
    }
}
