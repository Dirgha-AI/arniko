using System.IO;

namespace App.Delta;

public interface IPainter
{
    string Paint(string sheet);
}

public class DeltaPainter : IPainter
{
    public string Paint(string sheet)
    {
        return File.ReadAllText(sheet);
    }
}
