using System.IO;
using App.Base;

namespace App.Impl;

public class SaveHandler : HandlerBase
{
    public override string Handle(string seat)
    {
        return File.ReadAllText(seat);
    }
}
