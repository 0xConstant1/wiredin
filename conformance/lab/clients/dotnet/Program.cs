// .NET HttpClient on OpenSSL: the stack Prowlarr and Radarr (.NET 10) and
// Sonarr 4 (.NET 6) run on, configured as their ManagedHttpDispatcher is.
using System.Net;
using System.Text.Json;

var tag = args[0];
var sleep = int.Parse(args[1]);
var handler = new SocketsHttpHandler { AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Brotli };
var client = new HttpClient(handler)
{
    DefaultRequestVersion = HttpVersion.Version20,
    DefaultVersionPolicy = HttpVersionPolicy.RequestVersionOrLower,
    Timeout = TimeSpan.FromSeconds(20),
};
foreach (var url in args[2..])
{
    var o = new Dictionary<string, object> { ["client"] = Environment.GetEnvironmentVariable("LAB_NAME") ?? "dotnet", ["test"] = tag, ["url"] = url };
    try
    {
        var req = new HttpRequestMessage(HttpMethod.Get, url) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
        req.Headers.TryAddWithoutValidation("User-Agent", $"lab/dotnet/{tag}");
        using var resp = await client.SendAsync(req);
        await resp.Content.ReadAsStringAsync();
        o["ok"] = true; o["proto"] = resp.Version.ToString(); o["status"] = (int)resp.StatusCode;
    }
    catch (Exception e)
    {
        o["ok"] = false;
        var msgs = new List<string>();
        for (var x = e; x != null; x = x.InnerException) msgs.Add($"{x.GetType().Name}: {x.Message}");
        o["error"] = string.Join(" <- ", msgs);
    }
    Console.WriteLine(JsonSerializer.Serialize(o));
}
await Task.Delay(sleep * 1000);
