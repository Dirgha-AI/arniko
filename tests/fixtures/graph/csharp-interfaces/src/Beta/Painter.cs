namespace App.Beta;

public interface IPainter
{
    string Paint(string sheet);
}

public class Painter : IPainter
{
    public string Paint(string sheet)
    {
        return sheet.ToUpperInvariant();
    }
}
