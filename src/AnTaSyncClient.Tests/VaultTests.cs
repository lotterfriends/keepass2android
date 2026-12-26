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
    private sealed class MemoryState : IAnTaSyncStateStore
    {
      private readonly Dictionary<string, AnTaSyncKnownVersion> _versions = new();
      public AnTaSyncKnownVersion? Get(string fileId) => _versions.GetValueOrDefault(fileId);
      public void Set(string fileId, AnTaSyncKnownVersion version) => _versions[fileId] = version;
      public bool RolledBack { get; set; }

      public void Reset()
      {
        _versions.Clear();
        RolledBack = false;
      }
    }

    private static readonly string? RealServer = Environment.GetEnvironmentVariable("ANTASYNC_TEST_SERVER");

    private readonly FakeServer _fake = new();
    private readonly byte[] _masterKey = RandomNumberGenerator.GetBytes(32);
    private string? _ownerToken;

    public void Dispose() => _fake.Dispose();

    private async Task<AnTaSyncVault> PairAsync(string deviceName = "Handy") => new(await PairAccountAsync(deviceName), new MemoryState());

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
        string deviceId = AnTaSyncCrypto.NewDeviceId();
        var vault = await PostAsync("vaults", Environment.GetEnvironmentVariable("ANTASYNC_TEST_SETUP_TOKEN")!,
          new JsonObject { ["vaultId"] = crypto.VaultId, ["deviceId"] = deviceId, ["encName"] = crypto.SealDeviceName("Test", deviceId) });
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
      var vault = new AnTaSyncVault((await PairAccountAsync("Handy")) with { Token = "wrong" }, new MemoryState());
      Assert.Equal("unauthorized", (await Assert.ThrowsAsync<AnTaSyncServerException>(() => vault.ListAsync(""))).Code);
    }

    [Fact]
    public async Task UnpairingRemovesTheDevice()
    {
      var account = AnTaSyncAccount.Deserialize((await PairAccountAsync("Handy")).Serialize());
      Assert.True(await AnTaSyncVault.UnpairAsync(account));
      if (RealServer == null)
        Assert.Empty(_fake.DeviceIds);
      else
        await Assert.ThrowsAsync<AnTaSyncServerException>(() => new AnTaSyncVault(account, new MemoryState()).ListAsync(""));
      //again, as if it had been removed on another device
      Assert.True(await AnTaSyncVault.UnpairAsync(account));

      //stored by a version that did not remember the id
      var old = AnTaSyncAccount.Deserialize(Bytes("{\"server\":\"https://x\",\"masterKey\":\"" + Convert.ToBase64String(_masterKey)
        + "\",\"token\":\"t\",\"deviceName\":\"Handy\"}"));
      Assert.False(await AnTaSyncVault.UnpairAsync(old));
    }

    //The following tests need a server that misbehaves, so they always use FakeServer

    private AnTaSyncVault FakeVault(MemoryState? state = null) =>
      new(new AnTaSyncAccount(_fake.Url, _masterKey, "token", "Handy"), state ?? new MemoryState());

    /// <summary>Stores a version that another client could have written.</summary>
    private void PutOnFake(string path, string json, long rev = 1)
    {
      var crypto = new AnTaSyncCrypto(_masterKey);
      string fileId = crypto.FileId(path);
      _fake.Files[fileId] = [new FakeServer.Version(rev, _fake.NextSeq(), crypto.SealMetadata(fileId, rev, Bytes(json)))];
    }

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
    public async Task StopsAtAnOlderStateUntilTheUserAcceptsIt()
    {
      var state = new MemoryState();
      var vault = FakeVault(state);
      string v1 = await vault.WriteAsync("a.kdbx", Bytes("1"), null);
      await vault.WriteAsync("b.kdbx", Bytes("b"), null);
      await vault.WriteAsync("a.kdbx", Bytes("2"), v1);
      _fake.Files[new AnTaSyncCrypto(_masterKey).FileId("a.kdbx")].RemoveAt(1);

      await Assert.ThrowsAsync<AnTaSyncRolledBackException>(() => vault.ReadAsync("a.kdbx"));
      //also for other files and after a restart
      vault = FakeVault(state);
      await Assert.ThrowsAsync<AnTaSyncRolledBackException>(() => vault.ReadAsync("b.kdbx"));
      await Assert.ThrowsAsync<AnTaSyncRolledBackException>(() => vault.WriteAsync("b.kdbx", Bytes("c"), "1"));

      state.Reset();
      vault = FakeVault(state);
      Assert.Equal(Bytes("1"), (await vault.ReadAsync("a.kdbx")).Content);
      await vault.WriteAsync("a.kdbx", Bytes("3"), v1);
    }

    [Fact]
    public async Task DetectsAMissingFile()
    {
      var vault = FakeVault();
      await vault.WriteAsync("a.kdbx", Bytes("1"), null);
      _fake.Files.Clear();
      await Assert.ThrowsAsync<AnTaSyncRolledBackException>(() => vault.ReadAsync("a.kdbx"));
    }

    [Fact]
    public async Task DetectsAnotherVersionWithTheSameRevision()
    {
      var vault = FakeVault();
      await vault.WriteAsync("a.kdbx", Bytes("1"), null);
      PutOnFake("a.kdbx", """{"path":"a.kdbx","size":0,"modified":1,"chunks":[]}""");
      await Assert.ThrowsAsync<AnTaSyncRolledBackException>(() => vault.ReadAsync("a.kdbx"));
    }

    [Fact]
    public async Task DetectsAnotherEpoch()
    {
      var vault = FakeVault();
      await vault.WriteAsync("a.kdbx", Bytes("1"), null);
      await vault.ListAsync("");
      await vault.ListAsync("");
      _fake.Epoch = "e2";
      await Assert.ThrowsAsync<AnTaSyncRolledBackException>(() => vault.ListAsync(""));
    }

    [Fact]
    public async Task SkipsUnreadableFilesAndDoesNotOverwriteThem()
    {
      var vault = FakeVault();
      await vault.WriteAsync("gut.kdbx", Bytes("1"), null);
      PutOnFake("unvollständig.kdbx", """{"path":"unvollständig.kdbx","size":0,"chunks":[]}""");
      PutOnFake("null.kdbx", """{"path":"null.kdbx","size":0,"modified":1,"chunks":null}""");
      PutOnFake("fremd.kdbx", """{"path":"anders.kdbx","size":0,"modified":1,"chunks":[]}""");

      Assert.Equal(new[] { "gut.kdbx" }, (await vault.ListAsync("")).Select(e => e.Path));
      Assert.Equal(3, vault.UnreadableFiles);
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => vault.WriteAsync("null.kdbx", Bytes("2"), null));
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => vault.DeleteAsync("null.kdbx"));
    }

    [Fact]
    public async Task KeepsUnknownMetadata()
    {
      PutOnFake("a.kdbx", """{"path":"a.kdbx","size":0,"modified":1,"chunks":[],"mode":{"x":[1,true]}}""");
      await FakeVault().WriteAsync("a.kdbx", Bytes("2"), "1");

      var (fileId, versions) = _fake.Files.Single();
      var meta = JsonNode.Parse(new AnTaSyncCrypto(_masterKey).OpenMetadata(fileId, 2, versions[^1].Meta))!;
      Assert.Equal("""{"x":[1,true]}""", meta["mode"]!.ToJsonString());
      Assert.Equal("Handy", (string)meta["device"]!);
    }

    [Fact]
    public async Task ChoosesAnotherDeviceIdWhenItIsTaken()
    {
      _fake.TakenDeviceIds = 2;
      _fake.Invites.Add("i");
      Assert.Equal("token", (await AnTaSyncVault.PairAsync(new AnTaSyncPairingCode(new Uri(_fake.Url), _masterKey, "i"), "Handy")).Token);
      Assert.Matches("^[0-9a-f]{32}$", _fake.DeviceIds.Single());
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
      //without the state, which would already notice the other version
      await Assert.ThrowsAsync<AnTaSyncIntegrityException>(() => FakeVault().FindAsync("a.kdbx"));
    }
  }
}
