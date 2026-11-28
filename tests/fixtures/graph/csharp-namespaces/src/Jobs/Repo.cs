namespace App.Jobs;

public interface IRepo
{
    string Get(string key);
}

public class Repo : IRepo
{
    public virtual string Get(string key) => key;
}

public class CachedRepo : Repo
{
    public override string Get(string key) => "cached " + key;
}
