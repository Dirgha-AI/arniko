using Microsoft.AspNetCore.Mvc;

namespace App.Jobs;

public partial class Job
{
    private readonly Repo _repo;
}

public class DirectController : ControllerBase
{
    public string Build(string key)
    {
        var direct = new Repo();
        return direct.Get(key);
    }
}
