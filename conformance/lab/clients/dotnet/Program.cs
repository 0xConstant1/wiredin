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
    Timeout = TimeSpan.FromSeconds(tag == "h1-slow" ? 300 : 20),
};
foreach (var word in args[2..])
{
    if (word.StartsWith("wait:")) { await Task.Delay(1000 * int.Parse(word[5..])); continue; }
    var cookie = word.StartsWith("cookie:");
    var expect = word.StartsWith("expect:");
    var arg = cookie ? word[7..] : expect ? "post:" + word[7..] : word;
    var o = new Dictionary<string, object> { ["client"] = Environment.GetEnvironmentVariable("LAB_NAME") ?? "dotnet", ["test"] = tag, ["url"] = arg };
    try
    {
        // "post:URL" POSTs 1 KiB; "late:URL" the same, its first byte 500 ms
        // after HttpClient asks for the body.
        var late = arg.StartsWith("late:");
        var post = late || arg.StartsWith("post:");
        var url = post ? arg[5..] : arg;
        var req = new HttpRequestMessage(post ? HttpMethod.Post : HttpMethod.Get, url) { Version = HttpVersion.Version20, VersionPolicy = HttpVersionPolicy.RequestVersionOrLower };
        req.Headers.TryAddWithoutValidation("User-Agent", $"lab/dotnet/{tag}");
        if (cookie) req.Headers.TryAddWithoutValidation("Cookie", "a=1; session=0123456789abcdefghijklmnop");
        if (expect) req.Headers.ExpectContinue = true;
        if (post)
        {
            req.Content = late ? new LateContent() : new ByteArrayContent(new byte[1024]);
            req.Content.Headers.TryAddWithoutValidation("Content-Type", "application/octet-stream");
        }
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

class LateContent : HttpContent
{
    protected override async Task SerializeToStreamAsync(Stream stream, TransportContext context)
    {
        await Task.Delay(500);
        await stream.WriteAsync(new byte[1024]);
    }

    protected override bool TryComputeLength(out long length)
    {
        length = 1024;
        return true;
    }
}
