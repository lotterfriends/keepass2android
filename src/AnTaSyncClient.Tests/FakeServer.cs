using System.Net;
using System.Text;
using System.Text.Json.Nodes;

namespace AnTaSync.Client.Tests
{
  /// <summary>
  /// Minimal in-memory AnTaSync server. Its state is public, so that tests can play a faulty or malicious server.
  /// </summary>
  public sealed class FakeServer : IDisposable
  {
    public sealed record Version(long Rev, long Seq, string Meta);

    private readonly HttpListener _listener = new();
    public Dictionary<string, List<Version>> Files { get; } = new();
    public Dictionary<string, byte[]> Chunks { get; } = new();
    public HashSet<string> Invites { get; } = new();
    public HashSet<string> DeviceIds { get; } = new();
    /// <summary>Number of join requests to refuse, as if the device id was taken.</summary>
    public int TakenDeviceIds { get; set; }
    public string Epoch { get; set; } = "e1";
    public string Url { get; }
    private long _seq;
    public long NextSeq() => ++_seq;

    public FakeServer()
    {
      using (var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0))
      {
        probe.Start();
        Url = $"http://127.0.0.1:{((IPEndPoint)probe.LocalEndpoint).Port}";
      }
      _listener.Prefixes.Add(Url + "/");
      _listener.Start();
      _ = Task.Run(async () =>
      {
        while (_listener.IsListening)
        {
          try { Handle(await _listener.GetContextAsync()); }
          catch (Exception e) when (e is HttpListenerException or ObjectDisposedException) { return; }
        }
      });
    }

    private void Handle(HttpListenerContext context)
    {
      using var input = new MemoryStream();
      context.Request.InputStream.CopyTo(input);
      var parts = context.Request.Url!.AbsolutePath.Split('/').Skip(2).ToArray();
      string id = parts.Length > 1 ? parts[1] : "";
      var (status, body) = $"{context.Request.HttpMethod} {parts[0]}" switch
      {
        "POST join" => Join(Json(input)),
        _ when context.Request.Headers["Authorization"] != "Bearer token" => (401, Error("unauthorized")),
        "GET changes" when context.Request.QueryString["epoch"] is { } epoch && epoch != Epoch => (409, Error("rolled-back")),
        "GET changes" => (200, Changes(long.Parse(context.Request.QueryString["since"]!))),
        "GET files" => Files.TryGetValue(id, out var versions) ? (200, Describe(id, versions[^1])) : (404, Error("not-found")),
        "PUT files" => Put(id, Json(input)),
        "POST chunks" => (200, new JsonObject { ["missing"] = new JsonArray(Json(input)["ids"]!.AsArray().Select(i => (string)i!).Where(i => !Chunks.ContainsKey(i)).Select(i => (JsonNode)i).ToArray()) }),
        "DELETE devices" => DeviceIds.Remove(id) ? (204, Array.Empty<byte>()) : (404, Error("not-found")),
        "PUT chunks" => PutChunk(id, input.ToArray()),
        "GET chunks" => Chunks.TryGetValue(id, out var chunk) ? (200, chunk) : (404, (object)Error("not-found")),
        _ => (404, Error("not-found"))
      };
      context.Response.StatusCode = status;
      byte[] data = body as byte[] ?? Encoding.UTF8.GetBytes(((JsonNode)body).ToJsonString());
      if (status != 204)
        context.Response.OutputStream.Write(data);
      context.Response.Close();
    }

    private static JsonNode Json(MemoryStream input) => JsonNode.Parse(input.ToArray())!;
    private static JsonObject Error(string code) => new() { ["error"] = code };
    private static JsonObject Describe(string id, Version v) => new() { ["fileId"] = id, ["rev"] = v.Rev, ["seq"] = v.Seq, ["meta"] = v.Meta };

    private (int, object) Join(JsonNode body)
    {
      string deviceId = (string)body["deviceId"]!;
      if (TakenDeviceIds-- > 0 || !DeviceIds.Add(deviceId))
        return (409, Error("device-exists"));
      return Invites.Remove((string)body["invite"]!)
        ? (201, new JsonObject { ["deviceId"] = deviceId, ["token"] = "token" })
        : (403, Error("invalid-invite"));
    }

    private (int, object) PutChunk(string id, byte[] body)
    {
      Chunks[id] = body;
      return (204, body);
    }

    private JsonObject Changes(long since)
    {
      //one entry per page, to test paging
      var pending = Files.Select(f => (f.Key, Version: f.Value[^1])).Where(f => f.Version.Seq > since).OrderBy(f => f.Version.Seq).ToList();
      var page = pending.Take(1).ToList();
      return new JsonObject
      {
        ["changes"] = new JsonArray(page.Select(f => (JsonNode)Describe(f.Key, f.Version)).ToArray()),
        ["cursor"] = page.Count > 0 ? page[0].Version.Seq : since,
        ["epoch"] = Epoch,
        ["more"] = pending.Count > 1,
        ["head"] = _seq
      };
    }

    private (int, object) Put(string id, JsonNode body)
    {
      var versions = Files.TryGetValue(id, out var existing) ? existing : new List<Version>();
      long rev = versions.Count > 0 ? versions[^1].Rev : 0;
      if ((long)body["baseRev"]! != rev)
        return (409, new JsonObject { ["error"] = "conflict", ["rev"] = rev });
      versions.Add(new Version(rev + 1, ++_seq, (string)body["meta"]!));
      Files[id] = versions;
      return (200, new JsonObject { ["rev"] = rev + 1, ["seq"] = _seq });
    }

    public void Dispose() => _listener.Close();
  }
}
