using System.IO;

namespace App.Alpha;

public interface IPainter
{
    string Paint(string path);
}

public class Painter : IPainter
{
    public string Paint(string path)
    {
        return File.ReadAllText(path);
    }
}
