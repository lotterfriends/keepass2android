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


#if !NoNet
using System.Collections.Concurrent;
using System.Runtime.Versioning;
using Android.Content;
using Android.OS;
using AnTaSync.Client;
using KeePassLib.Serialization;
using KeePassLib.Utility;

namespace keepass2android.Io
{
  /// <summary>
  /// Stores files in an end-to-end encrypted AnTaSync account. This class only maps the
  /// IFileStorage calls, protocol and encryption are in the AnTaSyncClient project.
  /// </summary>
  [SupportedOSPlatform("android23.0")]
  public class AnTaSyncFileStorage : IFileStorage, IRemoteChangeDetector
  {
    private readonly Context _appContext;
    private readonly IKp2aApp _app;
    private readonly AnTaSyncAccountStore _accounts;
    private readonly ConcurrentDictionary<string /*account id*/, AnTaSyncVault> _vaults = new();

    /// <summary>
    /// Version of each file when it was last read or written here. Writing is only allowed on top
    /// of this version, so changes made by other devices are never overwritten unseen.
    /// </summary>
    private readonly ConcurrentDictionary<string /*path*/, string> _seenVersions = new();

    public AnTaSyncFileStorage(Context appContext, IKp2aApp app)
    {
      _appContext = appContext;
      _app = app;
      _accounts = new AnTaSyncAccountStore(appContext);
      AnTaSyncAccountStore.AccountChanged += accountId =>
      {
        _vaults.TryRemove(accountId, out _);
        //after a rollback the same revision may stand for another content
        foreach (string path in _seenVersions.Keys.Where(p => AnTaSyncPath.Parse(p).AccountId == accountId))
          _seenVersions.TryRemove(path, out _);
      };
    }

    /// <summary>Credentials are protected by an AES key in the Android key store, which needs Android 6.</summary>
    [SupportedOSPlatformGuard("android23.0")]
    public static bool IsSupported => (int)Build.VERSION.SdkInt >= 23;

    public IEnumerable<string> SupportedProtocols
    {
      get { yield return AnTaSyncPath.ProtocolId; }
    }

    public bool UserShouldBackup => true;

    private AnTaSyncVault GetVault(AnTaSyncPath path)
    {
      return _vaults.GetOrAdd(path.AccountId, id => new AnTaSyncVault(_accounts.Get(id), _accounts.GetState(id)));
    }

    //IFileStorage is synchronous and is called from background threads
    private static T Run<T>(Func<Task<T>> action) => Task.Run(action).GetAwaiter().GetResult();
    private static void Run(Func<Task> action) => Task.Run(action).GetAwaiter().GetResult();

    public Stream OpenFileForRead(IOConnectionInfo ioc)
    {
      var path = AnTaSyncPath.Parse(ioc.Path);
      var (content, version) = Run(() => GetVault(path).ReadAsync(path.RelativePath));
      _seenVersions[path.ToString()] = version;
      return new MemoryStream(content, false);
    }

    private void Write(AnTaSyncPath path, byte[] content)
    {
      var vault = GetVault(path);
      if (!_seenVersions.TryGetValue(path.ToString(), out string? expected))
      {
        //not read since the app was started: accept what is there now, but still detect concurrent writes
        expected = Run(() => vault.FindAsync(path.RelativePath))?.Version;
      }
      _seenVersions[path.ToString()] = Run(() => vault.WriteAsync(path.RelativePath, content, expected));
    }

    private class WriteTransaction : IWriteTransaction
    {
      private readonly AnTaSyncFileStorage _storage;
      private readonly AnTaSyncPath _path;
      private readonly MemoryStream _stream = new();

      public WriteTransaction(AnTaSyncFileStorage storage, AnTaSyncPath path)
      {
        _storage = storage;
        _path = path;
      }

      public Stream OpenFile() => _stream;

      //ToArray also works when the caller has already closed the stream
      public void CommitWrite() => _storage.Write(_path, _stream.ToArray());

      public void Dispose() => _stream.Dispose();
    }

    public IWriteTransaction OpenWriteTransaction(IOConnectionInfo ioc, bool useFileTransaction)
    {
      //the server replaces a file atomically, so there is no difference for useFileTransaction
      return new WriteTransaction(this, AnTaSyncPath.Parse(ioc.Path));
    }

    public void Delete(IOConnectionInfo ioc)
    {
      var path = AnTaSyncPath.Parse(ioc.Path);
      Run(() => GetVault(path).DeleteAsync(path.RelativePath));
      _seenVersions.TryRemove(path.ToString(), out _);
    }

    public void CreateDirectory(IOConnectionInfo ioc, string newDirName)
    {
      var path = AnTaSyncPath.Parse(ioc.Path);
      Run(() => GetVault(path).CreateFolderAsync(path.Child(newDirName).RelativePath));
    }

    public IEnumerable<FileDescription> ListContents(IOConnectionInfo ioc)
    {
      var path = AnTaSyncPath.Parse(ioc.Path);
      var vault = GetVault(path);
      var entries = Run(() => vault.ListAsync(path.RelativePath));
      if (vault.UnreadableFiles > 0)
      {
        _app.UiThreadHandler.Post(() =>
          _app.ShowMessage(_appContext, _app.GetResourceString(UiStringKey.antasync_unreadable_files), MessageSeverity.Warning));
      }
      return entries.Select(entry => Describe(path.Child(entry.Name), entry)).ToList();
    }

    public FileDescription GetFileDescription(IOConnectionInfo ioc)
    {
      var path = AnTaSyncPath.Parse(ioc.Path);
      if (path.IsRoot)
      {
        return new FileDescription
        {
          CanRead = true,
          CanWrite = true,
          IsDirectory = true,
          DisplayName = path.ToDisplayString(),
          Path = path.ToString()
        };
      }
      var entry = Run(() => GetVault(path).FindAsync(path.RelativePath))
        ?? throw new FileNotFoundException("Did not find " + path.ToDisplayString());
      return Describe(path, entry);
    }

    private static FileDescription Describe(AnTaSyncPath path, AnTaSyncEntry entry)
    {
      return new FileDescription
      {
        CanRead = true,
        CanWrite = true,
        IsDirectory = entry.IsDirectory,
        DisplayName = entry.Name,
        LastModified = entry.LastModifiedUtc.ToLocalTime(),
        SizeInBytes = entry.Size,
        Path = path.ToString()
      };
    }

    //These may be called on the UI thread, where network access is not allowed. The content is compared when saving.
    public bool CheckForFileChangeFast(IOConnectionInfo ioc, string previousFileVersion) => false;
    public string GetCurrentFileVersionFast(IOConnectionInfo ioc) => null!;

    public bool HasUnseenRemoteChange(IOConnectionInfo ioc)
    {
      var path = AnTaSyncPath.Parse(ioc.Path);
      //a file that was deleted on another device is no change, because synchronizing would bring it back
      string? current = Run(() => GetVault(path).FindAsync(path.RelativePath))?.Version;
      //look up the seen version last, a write may have finished in the meantime
      return current != null && (!_seenVersions.TryGetValue(path.ToString(), out string? seen) || seen != current);
    }

    public string GetFilenameWithoutPathAndExt(IOConnectionInfo ioc) => UrlUtil.StripExtension(UrlUtil.GetFileName(ioc.Path));
    public string GetFileExtension(IOConnectionInfo ioc) => UrlUtil.GetExtension(ioc.Path);
    public string GetDisplayName(IOConnectionInfo ioc) => AnTaSyncPath.Parse(ioc.Path).ToDisplayString(_accounts.AccountIds);
    public string IocToPath(IOConnectionInfo ioc) => ioc.Path;
    public string CreateFilePath(string parent, string newFilename) => AnTaSyncPath.Parse(parent).Child(newFilename).ToString();
    public IOConnectionInfo GetParentPath(IOConnectionInfo ioc) => WithPath(ioc, AnTaSyncPath.Parse(ioc.Path).Parent());
    public IOConnectionInfo GetFilePath(IOConnectionInfo folderPath, string filename) => WithPath(folderPath, AnTaSyncPath.Parse(folderPath.Path).Child(filename));

    private static IOConnectionInfo WithPath(IOConnectionInfo ioc, AnTaSyncPath path)
    {
      var result = ioc.CloneDeep();
      result.Path = path.ToString();
      return result;
    }

    public bool RequiresCredentials(IOConnectionInfo ioc) => false;
    public bool RequiresSetup(IOConnectionInfo ioConnection) => false;
    public bool IsPermanentLocation(IOConnectionInfo ioc) => true;
    public bool IsReadOnly(IOConnectionInfo ioc, OptionalOut<UiStringKey>? reason = null) => false;

    public void StartSelectFile(IFileStorageSetupInitiatorActivity activity, bool isForSave, int requestCode, string protocolId)
    {
      activity.PerformManualFileSelect(isForSave, requestCode, protocolId);
    }

    public void PrepareFileUsage(IFileStorageSetupInitiatorActivity activity, IOConnectionInfo ioc, int requestCode, bool alwaysReturnSuccess)
    {
      Intent intent = new Intent();
      activity.IocToIntent(intent, ioc);
      activity.OnImmediateResult(requestCode, (int)FileStorageResults.FileUsagePrepared, intent);
    }

    public void PrepareFileUsage(Context ctx, IOConnectionInfo ioc) { }
    public void OnCreate(IFileStorageSetupActivity activity, Bundle savedInstanceState) { }
    public void OnResume(IFileStorageSetupActivity activity) { }
    public void OnStart(IFileStorageSetupActivity activity) { }
    public void OnActivityResult(IFileStorageSetupActivity activity, int requestCode, int resultCode, Intent data) { }
  }
}
#endif
