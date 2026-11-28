using System.IO;

namespace App.Jobs;

public partial class Job
{
    public string Run(string path)
    {
        return _repo.Get(path) + File.ReadAllText(path);
    }
}
