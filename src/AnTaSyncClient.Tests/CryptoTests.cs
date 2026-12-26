using System.Text;
using System.Text.Json.Nodes;

namespace AnTaSync.Client.Tests
{
  /// <summary>Compares with the test vectors of the AnTaSync project (docs/test-vectors.json there).</summary>
  public class CryptoTests
  {
    private static readonly JsonNode Vectors = JsonNode.Parse(File.ReadAllText("test-vectors.json"))!;
    private static string Text(JsonNode node, string key) => (string)node[key]!;
    private static readonly AnTaSyncCrypto Crypto = new(Base64UrlBytes(Text(Vectors, "masterKey")));

    private static byte[] Base64UrlBytes(string s) =>
      Convert.FromBase64String(s.Replace('-', '+').Replace('_', '/').PadRight((s.Length + 3) / 4 * 4, '='));

    [Fact]
    public void DerivesIds()
    {
      Assert.Equal(Text(Vectors, "vaultId"), Crypto.VaultId);
      Assert.Equal(Text(Vectors, "fileId"), Crypto.FileId(Text(Vectors, "path")));
    }

    [Fact]
    public void OpensChunk()
    {
      var chunk = Vectors["chunk"]!;
      byte[] plaintext = Base64UrlBytes(Text(chunk, "plaintext"));
      Assert.Equal(Text(chunk, "id"), Crypto.ChunkId(plaintext));
      Assert.Equal(plaintext, Crypto.OpenChunk(Text(chunk, "id"), Base64UrlBytes(Text(chunk, "sealed"))));
      Assert.Equal(plaintext, Crypto.OpenChunk(Text(chunk, "id"), Crypto.SealChunk(Text(chunk, "id"), plaintext)));
    }

    [Fact]
    public void OpensMetadataOnlyForItsRevision()
    {
      var meta = Vectors["meta"]!;
      long rev = (long)meta["rev"]!;
      string fileId = Text(Vectors, "fileId");
      Assert.Equal(Text(meta, "json"), Encoding.UTF8.GetString(Crypto.OpenMetadata(fileId, rev, Text(meta, "sealed"))));
      Assert.Throws<AnTaSyncIntegrityException>(() => Crypto.OpenMetadata(fileId, rev + 1, Text(meta, "sealed")));
    }

    [Fact]
    public void OpensDeviceName()
    {
      var device = Vectors["deviceName"]!;
      Assert.Equal(Text(device, "name"), Crypto.OpenDeviceName(Text(device, "sealed"), Text(device, "deviceId")));
      Assert.Throws<AnTaSyncIntegrityException>(() => Crypto.OpenDeviceName(Text(device, "sealed"), AnTaSyncCrypto.NewDeviceId()));
    }

    [Fact]
    public void ParsesPairingCode()
    {
      var pairing = Vectors["pairing"]!;
      string text = Text(pairing, "code");
      var code = AnTaSyncPairingCode.Parse(" " + text.Insert(40, "\n") + "\n");
      Assert.Equal(new Uri(Text(pairing, "server")), code.Server);
      Assert.Equal(Text(pairing, "invite"), code.Invite);
      Assert.Equal(Text(Vectors, "masterKey"), Convert.ToBase64String(code.MasterKey).TrimEnd('='));
      Assert.False(code.IsInsecure);

      foreach (string broken in new[] { "", "https://example.org", text[..^10], "antasync1:", "antasync1:e30" })
        Assert.Throws<FormatException>(() => AnTaSyncPairingCode.Parse(broken));
    }

    [Fact]
    public void PathsRoundtripAndRejectTraversal()
    {
      string account = AnTaSyncPath.BuildAccountId(new Uri("https://example.org:8443/sync"), "abc");
      var file = AnTaSyncPath.Parse(AnTaSyncPath.Prefix + account).Child("Ordner").Child("Mein Tresor%.kdbx");
      Assert.Equal("antasync://abc@example.org:8443%2Fsync/Ordner/Mein Tresor%.kdbx", file.ToString());
      Assert.Equal(file, AnTaSyncPath.Parse(file.ToString()));
      Assert.Equal("Ordner", file.Parent().RelativePath);
      Assert.True(file.Parent().Parent().IsRoot);
      Assert.Throws<FormatException>(() => AnTaSyncPath.Parse("antasync://a@b/../x"));
      Assert.Throws<FormatException>(() => AnTaSyncPath.Parse("antasync://"));
    }

    [Fact]
    public void DisplayNameContainsTheAccountOnlyIfNeeded()
    {
      var file = AnTaSyncPath.Parse("antasync://12ab@example.org/Safes/private.kdbx");
      Assert.Equal("antasync://Safes/private.kdbx", file.ToDisplayString(["12ab@example.org"]));
      Assert.Equal("antasync://12ab@example.org/Safes/private.kdbx", file.ToDisplayString(["12ab@example.org", "34cd@example.org"]));
      //the vault of the file was removed, another one is paired
      Assert.Equal("antasync://12ab@example.org/Safes/private.kdbx", file.ToDisplayString(["34cd@example.org"]));
    }
  }
}
