// .NET HttpClient on OpenSSL: the stack Prowlarr and Radarr (.NET 10) and
// Sonarr 4 (.NET 6) run on, configured as their ManagedHttpDispatcher is.
using System.Net;
using System.Text.Json;

if (args[0] == "spell") { await Spelling.Run(args[1..]); return; }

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
    var added = word.StartsWith("headers:");
    var arg = cookie ? word[7..] : added ? word[8..] : expect ? "post:" + word[7..] : word;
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
        if (added) foreach (var (name, value) in Spelling.Lab) req.Headers.Add(name, value);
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

// Spelling shows what HttpHeaders.Add makes of a header. "lab spell FILE" reads a JSON
// array of requests, each a list of [name, value] pairs, adds them in turn and prints
// what SocketsHttpHandler writes: one line per request, {"give": ..., "want": [lines]},
// with want null where Add refuses a value.
static class Spelling
{
    // What a headers: URL carries; the wiredin client's _dotnetHeaders hold the same.
    public static readonly (string, string)[] Lab =
    {
        ("accept", "text/html;q=0.90 ,application/json;charset=utf-8,*/*;Q=0.5"),
        ("accept-language", "en-US,en;q=0.50"),
        ("CACHE-CONTROL", "max-age=0,no-cache"),
        ("if-none-match", "\"a\",W/\"b\""),
        ("referer", "https://example.com"),
        ("x-request-id", "7 ,8"),
        ("x-twice", "1"),
        ("cookie", "a=1"),
        ("X-Twice", "2"),
        ("Cookie", "b=2"),
    };

    static readonly HashSet<string> s_content = new(StringComparer.OrdinalIgnoreCase)
    {
        "Allow", "Content-Disposition", "Content-Encoding", "Content-Language", "Content-Length",
        "Content-Location", "Content-MD5", "Content-Range", "Content-Type", "Expires", "Last-Modified",
    };

    public static async Task Run(string[] args)
    {
        foreach (var give in JsonSerializer.Deserialize<string[][][]>(File.ReadAllText(args[0])))
        {
            var wire = new Wire();
            using var client = new HttpClient(new SocketsHttpHandler { ConnectCallback = (_, _) => new ValueTask<Stream>(wire), UseCookies = false });
            using var req = new HttpRequestMessage(HttpMethod.Get, "http://h/");
            string[] want = null;
            try
            {
                foreach (var h in give)
                {
                    if (s_content.Contains(h[0])) (req.Content ??= new ByteArrayContent(Array.Empty<byte>())).Headers.Add(h[0], h[1]);
                    else req.Headers.Add(h[0], h[1]);
                }
                using var resp = await client.SendAsync(req);
                want = System.Text.Encoding.Latin1.GetString(wire.Sent.ToArray()).Split("\r\n")[1..^2]
                    .Where(l => l != "Host: h" && l != "Content-Length: 0").ToArray();
            }
            catch (FormatException) { }
            Console.WriteLine(JsonSerializer.Serialize(new { give, want }, new JsonSerializerOptions { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
        }
    }

    // Wire keeps what is written to it and answers with an empty 200.
    sealed class Wire : Stream
    {
        public readonly MemoryStream Sent = new();
        readonly MemoryStream _answer = new(System.Text.Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override int Read(byte[] b, int o, int n) => _answer.Read(b, o, n);
        public override void Write(byte[] b, int o, int n) => Sent.Write(b, o, n);
        public override long Seek(long o, SeekOrigin w) => throw new NotSupportedException();
        public override void SetLength(long n) => throw new NotSupportedException();
    }
}
