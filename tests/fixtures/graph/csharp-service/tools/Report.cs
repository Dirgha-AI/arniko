using System;
using System.IO;

namespace App.Tools;

public static class Report
{
    public static void Main(string[] args)
    {
        var path = args[0];
        var body = File.ReadAllText(path);
        Console.WriteLine(body);
    }
}
