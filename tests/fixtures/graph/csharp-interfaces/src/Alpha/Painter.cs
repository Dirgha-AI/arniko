using System.IO;

namespace App.Alpha;

public interface IPainter
{
    string Paint(string sheet);
}

public class Painter : IPainter
{
    public string Paint(string sheet)
    {
        return File.ReadAllText(sheet);
    }
}
