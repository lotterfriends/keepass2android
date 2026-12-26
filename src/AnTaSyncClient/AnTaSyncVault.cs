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
using System.Text.Json;

namespace AnTaSync.Client
{
  /// <summary>
  /// Remembers the highest revision seen of each file, also after a restart. This is how a server
  /// that serves an outdated version of a file gets noticed.
  /// </summary>
  public interface IAnTaSyncRevisionStore
  {
    long Get(string fileId);
    void Set(string fileId, long revision);
  }

  public sealed class AnTaSyncVault : IAnTaSyncVault
  {
    private readonly AnTaSyncAccount _account;
    private readonly AnTaSyncCrypto _crypto;
    private readonly AnTaSyncApi _api;
    private readonly IAnTaSyncRevisionStore _revisions;

    /// <summary>
    /// One operation at a time. Otherwise a slow answer to an earlier request would look like an outdated revision.
    /// </summary>
    private readonly SemaphoreSlim _lock = new(1);
    private readonly Dictionary<string /*file id*/, (long Rev, FileMetadata Meta)> _listing = new();
    private long _cursor;

    /// <summary>
    /// The protocol only knows files, folders exist through the files in them. Newly created folders
    /// are kept here until a file is stored in them.
    /// </summary>
    private readonly ConcurrentDictionary<string, DateTime /*created*/> _newFolders = new();

    public AnTaSyncVault(AnTaSyncAccount account, IAnTaSyncRevisionStore revisions)
    {
      _account = account;
      _crypto = new AnTaSyncCrypto(account.MasterKey);
      _api = new AnTaSyncApi(account.Server, account.Token);
      _revisions = revisions;
    }

    private async Task<T> LockedAsync<T>(Func<Task<T>> action, CancellationToken ct)
    {
      await _lock.WaitAsync(ct).ConfigureAwait(false);
      try
      {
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
      var response = await new AnTaSyncApi(server, null)
        .JoinAsync(new JoinRequest(code.Invite, crypto.VaultId, crypto.SealDeviceName(deviceName)), ct).ConfigureAwait(false);
      return new AnTaSyncAccount(server, code.MasterKey, response.Token, deviceName);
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
        Device = _account.DeviceName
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
      _revisions.Set(fileId, rev);
      return rev;
    }

    private async Task<(long Rev, FileMetadata Meta)?> GetCurrentAsync(string path, CancellationToken ct)
    {
      CheckPath(path);
      string fileId = _crypto.FileId(path);
      var version = await _api.GetFileAsync(fileId, ct).ConfigureAwait(false);
      if (version == null)
      {
        if (_revisions.Get(fileId) > 0)
          throw RolledBack(path);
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
        response = await _api.GetChangesAsync(_cursor, ct).ConfigureAwait(false);
        if (response.Head < _cursor || response.Cursor < _cursor)
          throw RolledBack("the vault");
        if (response.More && response.Cursor == _cursor)
          throw new AnTaSyncIntegrityException("The server does not deliver the list of files completely.");
        foreach (var change in response.Changes)
          _listing[change.FileId] = (change.Rev, OpenVersion(change));
        _cursor = response.Cursor;
      } while (response.More);

      return _listing.Values.Where(f => !f.Meta.Deleted).ToList();
    }

    private FileMetadata OpenVersion(FileVersion version)
    {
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

      CheckPath(meta.Path);
      if (_crypto.FileId(meta.Path) != version.FileId)
        throw new AnTaSyncIntegrityException("The metadata belong to another file.");

      long known = _revisions.Get(version.FileId);
      if (version.Rev < known)
        throw RolledBack(meta.Path);
      if (version.Rev > known)
        _revisions.Set(version.FileId, version.Rev);
      return meta;
    }

    private static AnTaSyncIntegrityException RolledBack(string what) =>
      new($"The AnTaSync server delivers an older state of {what} than before. It may have been restored from a backup or tampered with.");

    private static void CheckPath(string path)
    {
      if (path.Contains('\0') || path.Split('/').Any(part => part is "" or "." or ".."))
        throw new AnTaSyncIntegrityException("Invalid path in the vault.");
    }
  }
}
