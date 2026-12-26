// This file is part of Keepass2Android, Copyright 2025 Philipp Crocoll.
//
//   Keepass2Android is free software: you can redistribute it and/or modify
//   it under the terms of the GNU General Public License as published by
//   the Free Software Foundation, either version 3 of the License, or
//   (at your option) any later version.
//
//   Keepass2Android is distributed in the hope that it will be useful,
//   but WITHOUT ANY WARRANTY; without even the implied warranty of
//   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
//   GNU General Public License for more details.
//
//   You should have received a copy of the GNU General Public License
//   along with Keepass2Android.  If not, see <http://www.gnu.org/licenses/>.


using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace AnTaSync.Client
{
  /// <summary>Newest version of a file that was seen. The fingerprint tells apart different versions with the same revision.</summary>
  public sealed record AnTaSyncKnownVersion(long Revision, string Fingerprint);

  /// <summary>
  /// Remembers the newest version seen of each file, also after a restart. This is how a server that
  /// serves an outdated state gets noticed.
  /// </summary>
  public interface IAnTaSyncStateStore
  {
    AnTaSyncKnownVersion? Get(string fileId);
    void Set(string fileId, AnTaSyncKnownVersion version);

    /// <summary>Set when the server had an older state than before.</summary>
    bool RolledBack { get; set; }

    /// <summary>Forgets everything, after the user has decided to go on with the state of the server.</summary>
    void Reset();
  }

  public sealed class AnTaSyncVault : IAnTaSyncVault
  {
    private readonly AnTaSyncAccount _account;
    private readonly AnTaSyncCrypto _crypto;
    private readonly AnTaSyncApi _api;
    private readonly IAnTaSyncStateStore _state;

    /// <summary>
    /// One operation at a time. Otherwise a slow answer to an earlier request would look like an outdated revision.
    /// </summary>
    private readonly SemaphoreSlim _lock = new(1);
    private readonly Dictionary<string /*file id*/, (long Rev, FileMetadata Meta)> _listing = new();
    private readonly HashSet<string /*file id*/> _unreadable = new();
    private long _cursor;
    private string? _epoch;

    /// <summary>
    /// The protocol only knows files, folders exist through the files in them. Newly created folders
    /// are kept here until a file is stored in them.
    /// </summary>
    private readonly ConcurrentDictionary<string, DateTime /*created*/> _newFolders = new();

    public AnTaSyncVault(AnTaSyncAccount account, IAnTaSyncStateStore state)
    {
      _account = account;
      _crypto = new AnTaSyncCrypto(account.MasterKey);
      _api = new AnTaSyncApi(account.Server, account.Token);
      _state = state;
    }

    /// <summary>
    /// Number of files that the last listing left out because their metadata could not be read, e.g.
    /// because another device wrote them incorrectly.
    /// </summary>
    public int UnreadableFiles { get; private set; }

    private async Task<T> LockedAsync<T>(Func<Task<T>> action, CancellationToken ct)
    {
      await _lock.WaitAsync(ct).ConfigureAwait(false);
      try
      {
        if (_state.RolledBack)
          throw new AnTaSyncRolledBackException();
        return await action().ConfigureAwait(false);
      }
      finally
      {
        _lock.Release();
      }
    }

    /// <summary>Registers this device with the invitation in the pairing code.</summary>
    public static async Task<AnTaSyncAccount> PairAsync(AnTaSyncPairingCode code, string deviceName, CancellationToken ct = default)
    {
      string server = code.Server.AbsoluteUri.TrimEnd('/');
      var crypto = new AnTaSyncCrypto(code.MasterKey);
      var api = new AnTaSyncApi(server, null);
      for (int attempt = 1; ; attempt++)
      {
        string deviceId = AnTaSyncCrypto.NewDeviceId();
        try
        {
          var response = await api.JoinAsync(new JoinRequest(code.Invite, crypto.VaultId, deviceId, crypto.SealDeviceName(deviceName, deviceId)), ct)
            .ConfigureAwait(false);
          return new AnTaSyncAccount(server, code.MasterKey, response.Token, deviceName, deviceId);
        }
        catch (AnTaSyncServerException e) when (e.Code == "device-exists" && attempt < 3)
        {
          //the invite is still valid, so try again with another id
        }
      }
    }

    /// <summary>
    /// Signs this device off, so that its token is worth nothing anymore. Returns false if the device id is
    /// not known. The user can then remove the device on another one.
    /// </summary>
    public static async Task<bool> UnpairAsync(AnTaSyncAccount account, CancellationToken ct = default)
    {
      if (account.DeviceId == null)
        return false;
      try
      {
        await new AnTaSyncApi(account.Server, account.Token).DeleteDeviceAsync(account.DeviceId, ct).ConfigureAwait(false);
      }
      catch (AnTaSyncServerException e) when (e.Code is "unauthorized" or "not-found")
      {
        //already removed on another device
      }
      return true;
    }

    public Task<(byte[] Content, string Version)> ReadAsync(string path, CancellationToken ct = default) => LockedAsync(() => ReadCoreAsync(path, ct), ct);

    private async Task<(byte[] Content, string Version)> ReadCoreAsync(string path, CancellationToken ct)
    {
      var current = await GetCurrentAsync(path, ct).ConfigureAwait(false);
      if (current is not { Meta.Deleted: false } file)
        throw new FileNotFoundException("Did not find " + path);

      using var content = new MemoryStream();
      foreach (string id in file.Meta.Chunks)
      {
        byte[] chunk = _crypto.OpenChunk(id, await _api.GetChunkAsync(id, ct).ConfigureAwait(false));
        content.Write(chunk);
        if (content.Length > file.Meta.Size)
          break;
      }
      if (content.Length != file.Meta.Size)
        throw new AnTaSyncIntegrityException("The size of " + path + " does not match its metadata.");
      return (content.ToArray(), ToVersion(file.Rev));
    }

    public Task<string> WriteAsync(string path, byte[] content, string? expectedVersion, CancellationToken ct = default) => LockedAsync(() => WriteCoreAsync(path, content, expectedVersion, ct), ct);

    private async Task<string> WriteCoreAsync(string path, byte[] content, string? expectedVersion, CancellationToken ct)
    {
      CheckPath(path);
      var chunks = new List<string>();
      var chunkOffsets = new Dictionary<string, int>();
      for (int offset = 0; offset < content.Length; offset += AnTaSyncCrypto.ChunkSize)
      {
        string id = _crypto.ChunkId(ChunkAt(content, offset));
        chunks.Add(id);
        chunkOffsets[id] = offset;
      }

      var current = await GetCurrentAsync(path, ct).ConfigureAwait(false);
      //already stored, e.g. because the answer to an earlier attempt got lost
      if (current is { Meta.Deleted: false } same && same.Meta.Size == content.Length && same.Meta.Chunks.SequenceEqual(chunks))
        return ToVersion(same.Rev);
      long baseRev = CheckBase(path, current, expectedVersion);

      if (chunks.Count > 0)
      {
        foreach (string id in await _api.GetMissingChunksAsync(chunkOffsets.Keys, ct).ConfigureAwait(false))
        {
          if (!chunkOffsets.TryGetValue(id, out int offset))
            throw new AnTaSyncIntegrityException("The server asked for an unknown block.");
          await _api.PutChunkAsync(id, _crypto.SealChunk(id, ChunkAt(content, offset)), ct).ConfigureAwait(false);
        }
      }

      var meta = new FileMetadata
      {
        Path = path,
        Size = content.Length,
        Modified = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        Chunks = chunks.ToArray(),
        Device = _account.DeviceName,
        Unknown = current?.Meta.Unknown
      };
      return ToVersion(await PutAsync(meta, baseRev, ct).ConfigureAwait(false));
    }

    public Task DeleteAsync(string path, CancellationToken ct = default) => LockedAsync(async () =>
    {
      await DeleteCoreAsync(path, ct).ConfigureAwait(false);
      return true;
    }, ct);

    private async Task DeleteCoreAsync(string path, CancellationToken ct)
    {
      var current = await GetCurrentAsync(path, ct).ConfigureAwait(false);
      if (current is { Meta.Deleted: false } file)
      {
        await DeleteFileAsync(path, file.Rev, ct).ConfigureAwait(false);
        return;
      }

      //not a file, so it may be a folder
      var children = (await RefreshListingAsync(ct).ConfigureAwait(false)).Where(f => f.Meta.Path.StartsWith(path + "/", StringComparison.Ordinal)).ToList();
      bool wasNewFolder = _newFolders.TryRemove(path, out _);
      if (children.Count == 0 && !wasNewFolder)
        throw new FileNotFoundException("Did not find " + path);
      foreach (var child in children)
        await DeleteFileAsync(child.Meta.Path, child.Rev, ct).ConfigureAwait(false);
    }

    private Task DeleteFileAsync(string path, long rev, CancellationToken ct) => PutAsync(new FileMetadata
    {
      Path = path,
      Size = 0,
      Modified = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
      Chunks = [],
      Device = _account.DeviceName,
      Deleted = true
    }, rev, ct);

    public Task<IReadOnlyList<AnTaSyncEntry>> ListAsync(string folder, CancellationToken ct = default) => LockedAsync(() => ListCoreAsync(folder, ct), ct);

    private async Task<IReadOnlyList<AnTaSyncEntry>> ListCoreAsync(string folder, CancellationToken ct)
    {
      string prefix = folder.Length == 0 ? "" : folder + "/";
      var entries = new Dictionary<string, AnTaSyncEntry>();

      //a folder is as recent as the newest file in it
      void AddFolder(string path, DateTime modified)
      {
        if (!entries.TryGetValue(path, out var known) || (known.IsDirectory && known.LastModifiedUtc < modified))
          entries[path] = new AnTaSyncEntry(path, true, 0, modified, null);
      }

      foreach (var (rev, meta) in await RefreshListingAsync(ct).ConfigureAwait(false))
      {
        if (!meta.Path.StartsWith(prefix, StringComparison.Ordinal))
          continue;
        int slash = meta.Path.IndexOf('/', prefix.Length);
        if (slash < 0)
          entries[meta.Path] = ToEntry(rev, meta);
        else
          AddFolder(meta.Path.Substring(0, slash), ToUtc(meta.Modified));
      }
      foreach (var (path, created) in _newFolders)
      {
        if (path.StartsWith(prefix, StringComparison.Ordinal) && path.IndexOf('/', prefix.Length) < 0)
          AddFolder(path, created);
      }
      return entries.Values.OrderBy(e => !e.IsDirectory).ThenBy(e => e.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
    }

    public Task<AnTaSyncEntry?> FindAsync(string path, CancellationToken ct = default) => LockedAsync(() => FindCoreAsync(path, ct), ct);

    private async Task<AnTaSyncEntry?> FindCoreAsync(string path, CancellationToken ct)
    {
      if (await GetCurrentAsync(path, ct).ConfigureAwait(false) is { Meta.Deleted: false } file)
        return ToEntry(file.Rev, file.Meta);

      int slash = path.LastIndexOf('/');
      return (await ListCoreAsync(slash < 0 ? "" : path.Substring(0, slash), ct).ConfigureAwait(false))
        .FirstOrDefault(e => e.IsDirectory && e.Path == path);
    }

    public Task CreateFolderAsync(string path, CancellationToken ct = default)
    {
      CheckPath(path);
      _newFolders[path] = DateTime.UtcNow;
      return Task.CompletedTask;
    }

    private static AnTaSyncEntry ToEntry(long rev, FileMetadata meta) =>
      new(meta.Path, false, meta.Size, ToUtc(meta.Modified), ToVersion(rev));

    private static DateTime ToUtc(long milliseconds) => DateTimeOffset.FromUnixTimeMilliseconds(milliseconds).UtcDateTime;

    private static string ToVersion(long rev) => rev.ToString(CultureInfo.InvariantCulture);

    private static ReadOnlySpan<byte> ChunkAt(byte[] content, int offset) =>
      content.AsSpan(offset, Math.Min(AnTaSyncCrypto.ChunkSize, content.Length - offset));

    /// <summary>
    /// Returns the revision to build on, if nothing happened since expectedVersion that the caller doesn't know.
    /// A deletion does not count, because a change wins over it.
    /// </summary>
    private static long CheckBase(string path, (long Rev, FileMetadata Meta)? current, string? expectedVersion)
    {
      if (current is not { } file)
        return expectedVersion == null ? 0 : throw new AnTaSyncConflictException(path);
      if (!file.Meta.Deleted && ToVersion(file.Rev) != expectedVersion)
        throw new AnTaSyncConflictException(path);
      return file.Rev;
    }

    private async Task<long> PutAsync(FileMetadata meta, long baseRev, CancellationToken ct)
    {
      string fileId = _crypto.FileId(meta.Path);
      long rev = baseRev + 1;
      string sealedMeta = _crypto.SealMetadata(fileId, rev, JsonSerializer.SerializeToUtf8Bytes(meta, AnTaSyncJson.Default.FileMetadata));
      try
      {
        var response = await _api.PutFileAsync(fileId, new PutFileRequest(baseRev, sealedMeta, meta.Chunks), ct).ConfigureAwait(false);
        if (response.Rev != rev)
          throw new AnTaSyncIntegrityException("The server stored an unexpected revision.");
      }
      catch (AnTaSyncServerException e) when (e.Status == HttpStatusCode.Conflict)
      {
        throw new AnTaSyncConflictException(meta.Path);
      }
      _state.Set(fileId, new AnTaSyncKnownVersion(rev, Fingerprint(sealedMeta)));
      return rev;
    }

    private async Task<(long Rev, FileMetadata Meta)?> GetCurrentAsync(string path, CancellationToken ct)
    {
      CheckPath(path);
      string fileId = _crypto.FileId(path);
      var version = await _api.GetFileAsync(fileId, ct).ConfigureAwait(false);
      if (version == null)
      {
        if (_state.Get(fileId) != null)
          throw RolledBack();
        return null;
      }
      if (version.FileId != fileId)
        throw new AnTaSyncIntegrityException("The server answered with another file.");
      return (version.Rev, OpenVersion(version));
    }

    /// <summary>Fetches what changed since the last call and returns all files that are not deleted.</summary>
    private async Task<List<(long Rev, FileMetadata Meta)>> RefreshListingAsync(CancellationToken ct)
    {
      ChangesResponse response;
      do
      {
        try
        {
          response = await _api.GetChangesAsync(_cursor, _epoch, ct).ConfigureAwait(false);
        }
        catch (AnTaSyncServerException e) when (e.Code == "rolled-back")
        {
          throw RolledBack();
        }
        if (response.Head < _cursor || response.Cursor < _cursor)
          throw RolledBack();
        if (response.More && response.Cursor == _cursor)
          throw new AnTaSyncIntegrityException("The server does not deliver the list of files completely.");
        foreach (var change in response.Changes)
        {
          try
          {
            _listing[change.FileId] = (change.Rev, OpenVersion(change));
            _unreadable.Remove(change.FileId);
          }
          catch (AnTaSyncIntegrityException)
          {
            //one broken entry must not block the others
            _listing.Remove(change.FileId);
            _unreadable.Add(change.FileId);
          }
        }
        _cursor = response.Cursor;
        _epoch = response.Epoch;
      } while (response.More);

      UnreadableFiles = _unreadable.Count;
      return _listing.Values.Where(f => !f.Meta.Deleted).ToList();
    }

    /// <exception cref="AnTaSyncIntegrityException">the metadata are unreadable, which concerns only this file</exception>
    /// <exception cref="AnTaSyncRolledBackException"/>
    private FileMetadata OpenVersion(FileVersion version)
    {
      var known = _state.Get(version.FileId);
      var current = new AnTaSyncKnownVersion(version.Rev, Fingerprint(version.Meta));
      if (known != null && (current.Revision < known.Revision || (current.Revision == known.Revision && current != known)))
        throw RolledBack();

      FileMetadata meta;
      try
      {
        meta = JsonSerializer.Deserialize(_crypto.OpenMetadata(version.FileId, version.Rev, version.Meta), AnTaSyncJson.Default.FileMetadata)
          ?? throw new AnTaSyncIntegrityException("Empty metadata.");
      }
      catch (JsonException e)
      {
        throw new AnTaSyncIntegrityException("Unreadable metadata.", e);
      }

      //"required" only guarantees that the fields are present, not that they are different from null
      if (meta.Path == null || meta.Chunks == null)
        throw new AnTaSyncIntegrityException("Incomplete metadata.");
      CheckPath(meta.Path);
      if (_crypto.FileId(meta.Path) != version.FileId)
        throw new AnTaSyncIntegrityException("The metadata belong to another file.");

      //only now, because anything could be claimed about the revision of unreadable metadata
      if (current != known)
        _state.Set(version.FileId, current);
      return meta;
    }

    //every version is encrypted with a new nonce, so the ciphertext identifies it
    private static string Fingerprint(string sealedMeta) =>
      Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(sealedMeta)).AsSpan(0, 8));

    private AnTaSyncRolledBackException RolledBack()
    {
      _state.RolledBack = true;
      return new AnTaSyncRolledBackException();
    }

    private static void CheckPath(string path)
    {
      if (path.Contains('\0') || path.Split('/').Any(part => part is "" or "." or ".."))
        throw new AnTaSyncIntegrityException("Invalid path in the vault.");
    }
  }
}
