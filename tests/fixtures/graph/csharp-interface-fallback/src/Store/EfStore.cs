using System.IO;

namespace App.Store;

public abstract class StoreBase : IExternalStore
{
    public abstract string Get(string key);
}

public class EfStore : StoreBase
{
    public override string Get(string key)
    {
        return File.ReadAllText(key);
    }
}
