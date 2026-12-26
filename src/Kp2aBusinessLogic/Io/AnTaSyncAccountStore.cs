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
using System.Runtime.Versioning;
using Android.Content;
using Android.Security.Keystore;
using AnTaSync.Client;
using Java.Security;
using Javax.Crypto;
using Javax.Crypto.Spec;

namespace keepass2android.Io
{
  /// <summary>
  /// Keeps the paired AnTaSync vaults. They contain the key to all files in the vault, so they are
  /// encrypted with a key that cannot leave the Android key store.
  /// </summary>
  [SupportedOSPlatform("android23.0")]
  public class AnTaSyncAccountStore
  {
    private const string AccountsFile = "KP2A-AnTaSync-Accounts";
    private const string RevisionsFile = "KP2A-AnTaSync-Revisions";
    private const string KeyStoreName = "AndroidKeyStore";
    private const string KeyAlias = "KP2A-AnTaSync";
    private const string CipherName = "AES/GCM/NoPadding";
    private const int IvSize = 12;
    private const int TagBits = 128;

    private static readonly object KeyLock = new();

    private readonly Context _context;

    public AnTaSyncAccountStore(Context context)
    {
      _context = context.ApplicationContext ?? context;
    }

    /// <summary>Raised with the account id when an account was paired (again).</summary>
    public static event Action<string>? AccountChanged;

    private ISharedPreferences Accounts => _context.GetSharedPreferences(AccountsFile, FileCreationMode.Private)!;

    public IReadOnlyList<string> AccountIds => Accounts.All!.Keys.OrderBy(id => id).ToList();

    public AnTaSyncAccount Get(string accountId)
    {
      string? stored = Accounts.GetString(accountId, null);
      if (stored == null)
        throw new Exception("This device is not paired with this AnTaSync vault. Please select AnTaSync as storage and pair it.");
      try
      {
        byte[] data = Convert.FromBase64String(stored);
        var cipher = Cipher.GetInstance(CipherName)!;
        cipher.Init(CipherMode.DecryptMode, GetKey(), new GCMParameterSpec(TagBits, data, 0, IvSize));
        cipher.UpdateAAD(System.Text.Encoding.UTF8.GetBytes(accountId));
        return AnTaSyncAccount.Deserialize(cipher.DoFinal(data, IvSize, data.Length - IvSize)!);
      }
      catch (GeneralSecurityException e)
      {
        //e.g. the app data were restored on another device, where the key does not exist
        throw new Exception("The AnTaSync credentials can't be read anymore. Please pair this device again.", e);
      }
    }

    public void Save(AnTaSyncAccount account)
    {
      var cipher = Cipher.GetInstance(CipherName)!;
      cipher.Init(CipherMode.EncryptMode, GetKey());
      cipher.UpdateAAD(System.Text.Encoding.UTF8.GetBytes(account.Id));
      byte[] encrypted = cipher.DoFinal(account.Serialize())!;
      byte[] iv = cipher.GetIV()!;
      if (iv.Length != IvSize)
        throw new Exception("Unexpected IV size " + iv.Length);
      if (!Accounts.Edit()!.PutString(account.Id, Convert.ToBase64String(iv.Concat(encrypted).ToArray()))!.Commit())
        throw new IOException("Could not store the AnTaSync credentials.");
      AccountChanged?.Invoke(account.Id);
    }

    private static IKey GetKey()
    {
      lock (KeyLock)
      {
        var keyStore = KeyStore.GetInstance(KeyStoreName)!;
        keyStore.Load(null);
        var existing = keyStore.GetKey(KeyAlias, null);
        if (existing != null)
          return existing;

        var generator = KeyGenerator.GetInstance(KeyProperties.KeyAlgorithmAes, KeyStoreName)!;
        generator.Init(new KeyGenParameterSpec.Builder(KeyAlias, KeyStorePurpose.Encrypt | KeyStorePurpose.Decrypt)
          .SetBlockModes(KeyProperties.BlockModeGcm)!
          .SetEncryptionPaddings(KeyProperties.EncryptionPaddingNone)!
          .SetKeySize(256)!
          .Build()!);
        return generator.GenerateKey()!;
      }
    }

    public IAnTaSyncRevisionStore GetRevisions(string accountId) =>
      new RevisionStore(_context.GetSharedPreferences(RevisionsFile, FileCreationMode.Private)!, accountId);

    private class RevisionStore : IAnTaSyncRevisionStore
    {
      private readonly ISharedPreferences _preferences;
      private readonly string _prefix;

      public RevisionStore(ISharedPreferences preferences, string accountId)
      {
        _preferences = preferences;
        _prefix = accountId + "/";
      }

      public long Get(string fileId) => _preferences.GetLong(_prefix + fileId, 0);
      public void Set(string fileId, long revision) => _preferences.Edit()!.PutLong(_prefix + fileId, revision)!.Apply();
    }
  }
}
#endif
