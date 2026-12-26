using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;

namespace AnTaSync.Client.Tests
{
  /// <summary>
  /// Runs against FakeServer, or against a real server if ANTASYNC_TEST_SERVER (URL) and
  /// ANTASYNC_TEST_SETUP_TOKEN are set.
  /// </summary>
  public sealed class VaultTests : IDisposable
  {
    private sealed class MemoryRevisions : IAnTaSyncRevisionStore
    {
      private readonly Dictionary<string, long> _revisions = new();
      public long Get(string fileId) => _revisions.GetValueOrDefault(fileId);
      public void Set(string fileId, long revision) => _revisions[fileId] = revision;
    }

    private static readonly string? RealServer = Environment.GetEnvironmentVariable("ANTASYNC_TEST_SERVER");

    private readonly FakeServer _fake = new();
    private readonly byte[] _masterKey = RandomNumberGenerator.GetBytes(32);
    private string? _ownerToken;

    public void Dispose() => _fake.Dispose();

    private async Task<AnTaSyncVault> PairAsync(string deviceName = "Handy") => new(await PairAccountAsync(deviceName), new MemoryRevisions());

    private async Task<AnTaSyncAccount> PairAccountAsync(string deviceName) =>
      await AnTaSyncVault.PairAsync(await CreateCodeAsync(), deviceName);

    private async Task<AnTaSyncPairingCode> CreateCodeAsync()
    {
      if (RealServer == null)
      {
        string fakeInvite = Guid.NewGuid().ToString("N");
        _fake.Invites.Add(fakeInvite);
        return new AnTaSyncPairingCode(new Uri(_fake.Url), _masterKey, fakeInvite);
      }

      if (_ownerToken == null)
      {
        var crypto = new AnTaSyncCrypto(_masterKey);
        var vault = await PostAsync("vaults", Environment.GetEnvironmentVariable("ANTASYNC_TEST_SETUP_TOKEN")!,
          new JsonObject { ["vaultId"] = crypto.VaultId, ["encName"] = crypto.SealDeviceName("Test") });
        _ownerToken = (string)vault["token"]!;
      }
      return new AnTaSyncPairingCode(new Uri(RealServer), _masterKey, (string)(await PostAsync("invites", _ownerToken, new JsonObject()))["invite"]!);
    }

    private static async Task<JsonNode> PostAsync(string path, string token, JsonObject body)
    {
      using var http = new HttpClient();
      http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
      var response = await http.PostAsync($"{RealServer}/v1/{path}", JsonContent.Create(body));
      response.EnsureSuccessStatusCode();
      return JsonNode.Parse(await response.Content.ReadAsStringAsync())!;
    }

    private static byte[] Bytes(string s) => Encoding.UTF8.GetBytes(s);

    [Theory]
    [InlineData(0)]
    [InlineData(1000)]
    [InlineData(AnTaSyncCrypto.ChunkSize)]
    [InlineData(2 * AnTaSyncCrypto.ChunkSize + 5)]
    public async Task OtherDeviceReadsWhatWasWritten(int size)
    {
      var phone = await PairAsync();
      var laptop = await PairAsync("Laptop");
      byte[] content = RandomNumberGenerator.GetBytes(size);

      string version = await phone.WriteAsync("Tresore/Grüße.kdbx", content, null);

      var read = await laptop.ReadAsync("Tresore/Grüße.kdbx");
      Assert.Equal(content, read.Content);
      Assert.Equal(version, read.Version);
      Assert.Equal(size, (await laptop.FindAsync("Tresore/Grüße.kdbx"))!.Size);
    }

    [Fact]
    public async Task WritingAnUnseenChangeIsAConflict()
    {
      var phone = await PairAsync();
      var laptop = await PairAsync("Laptop");
      string v1 = await phone.WriteAsync("a.kdbx", Bytes("1"), null);
      string v2 = await laptop.WriteAsync("a.kdbx", Bytes("2"), v1);

      await Assert.ThrowsAsync<AnTaSyncConflictException>(() => phone.WriteAsync("a.kdbx", Bytes("3"), v1));
      await Assert.ThrowsAsync<AnTaSyncConflictException>(() => phone.WriteAsync("a.kdbx", Bytes("3"), null));
      Assert.Equal(Bytes("2"), (await phone.ReadAsync("a.kdbx")).Content);

      await phone.WriteAsync("a.kdbx", Bytes("3"), v2);
      Assert.Equal(Bytes("3"), (await laptop.ReadAsync("a.kdbx")).Content);
    }

    [Fact]
    public async Task RepeatingAWriteWhoseAnswerGotLostIsNoConflict()
    {
      var phone = await PairAsync();
      string v1 = await phone.WriteAsync("a.kdbx", Bytes("1"), null);
      string v2 = await phone.WriteAsync("a.kdbx", Bytes("2"), v1);
      Assert.Equal(v2, await phone.WriteAsync("a.kdbx", Bytes("2"), v1));
    }

    [Fact]
    public async Task AChangeWinsOverADeletion()
    {
      var phone = await PairAsync();
      var laptop = await PairAsync("Laptop");
      string v1 = await phone.WriteAsync("a.kdbx", Bytes("1"), null);
      await laptop.DeleteAsync("a.kdbx");
      Assert.Null(await phone.FindAsync("a.kdbx"));
      await Assert.ThrowsAsync<FileNotFoundException>(() => phone.ReadAsync("a.kdbx"));

      await phone.WriteAsync("a.kdbx", Bytes("2"), v1);
      Assert.Equal(Bytes("2"), (await laptop.ReadAsync("a.kdbx")).Content);
    }

    [Fact]
    public async Task ListsFoldersAndFollowsChanges()
    {
      var phone = await PairAsync();
      var laptop = await PairAsync("Laptop");
      await phone.WriteAsync("x.kdbx", Bytes("1"), null);
      await phone.WriteAsync("b/c/d.kdbx", Bytes("2"), null);
      await phone.WriteAsync("b/e.kdbx", Bytes("3"), null);
      await laptop.CreateFolderAsync("leer");

      Assert.Equal(new[] { "b", "leer", "x.kdbx" }, (await laptop.ListAsync("")).Select(e => e.Path));
      Assert.Equal(new[] { "b/c", "b/e.kdbx" }, (await laptop.ListAsync("b")).Select(e => e.Path));
      Assert.True((await laptop.FindAsync("b/c"))!.IsDirectory);

      await phone.DeleteAsync("b");
      Assert.Equal(new[] { "leer", "x.kdbx" }, (await laptop.ListAsync("")).Select(e => e.Path));
    }

    [Fact]
    public async Task APairingCodeWorksOnce()
    {
      var code = await CreateCodeAsync();
      var account = await AnTaSyncVault.PairAsync(code, "Handy");
      Assert.Equal(account.Id, AnTaSyncAccount.Deserialize(account.Serialize()).Id);
      var error = await Assert.ThrowsAsync<AnTaSyncServerException>(() => AnTaSyncVault.PairAsync(code, "Fremd"));
      Assert.Equal("invalid-invite", error.Code);
    }

    [Fact]
    public async Task ARemovedDeviceIsTold()
    {
      var vault = new AnTaSyncVault((await PairAccountAsync("Handy")) with { Token = "wrong" }, new MemoryRevisions());
      Assert.Equal("unauthorized", (await Assert.ThrowsAsync<AnTaSyncServerException>(() => vault.ListAsync(""))).Code);
    }

    //The following tests need a server that misbehaves, so they always use FakeServer

    private AnTaSyncVault FakeVault() =>
      new(new AnTaSyncAccount(_fake.Url, _masterKey, "token", "Handy"), new MemoryRevisions());

    [Fact]
    public async Task ServerOnlySeesCiphertext()
    {
      await FakeVault().WriteAsync("Geheim.kdbx", Bytes("streng geheimer Inhalt"), null);
      string stored = string.Concat(_fake.Files.Values.Select(v => v[^1].Meta)) + string.Concat(_fake.Files.Keys)
        + string.Concat(_fake.Chunks.Select(c => c.Key + Encoding.Latin1.GetString(c.Value)));
      Assert.DoesNotContain("geheim", stored, StringComparison.OrdinalIgnoreCase);
      Assert.DoesNotContain("kdbx", Encoding.Latin1.GetString(Convert.FromBase64String(
        _fake.Files.Values.Single()[0].Meta.Replace('-', '+').Replace('_', '/').PadRight((_fake.Files.Values.Single()[0].Meta.Length + 3) / 4 * 4, '='))));
    }

    [Fact]
    public async Task DetectsAnOlderVersion()
    {
      var vault = FakeVault();
      await vault.WriteAsync("a.kdbx", Bytes("2"), await vault.WriteAsync("a.kdbx", Bytes("1"), null));
      _fake.Files.Values.Single().RemoveAt(1);
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => vault.ReadAsync("a.kdbx"));
      _fake.Files.Clear();
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => vault.ReadAsync("a.kdbx"));
    }

    [Fact]
    public async Task DetectsTamperedContentAndSwappedFiles()
    {
      var vault = FakeVault();
      await vault.WriteAsync("a.kdbx", Bytes("aaa"), null);
      string a = _fake.Files.Keys.Single();
      await vault.WriteAsync("b.kdbx", Bytes("bbb"), null);
      string b = _fake.Files.Keys.Single(k => k != a);

      foreach (byte[] chunk in _fake.Chunks.Values)
        chunk[15] ^= 1;
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => vault.ReadAsync("a.kdbx"));

      _fake.Files[a] = _fake.Files[b];
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => vault.FindAsync("a.kdbx"));
    }
  }
}
