using System.Diagnostics;

namespace App.Service;

public interface IWorker
{
    void Perform(string command);
}

public class ShellWorker : IWorker
{
    public void Perform(string command) => Process.Start("sh", "-c " + command);
}

public class LogWorker : IWorker
{
    public void Perform(string command) => System.Console.WriteLine(command);
}
