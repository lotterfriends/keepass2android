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


using System.Security.Cryptography;
using System.Text;

namespace AnTaSync.Client
{
  /// <summary>Data from the server did not pass a cryptographic or plausibility check.</summary>
  public class AnTaSyncIntegrityException : IOException
  {
    public AnTaSyncIntegrityException(string message, Exception? inner = null) : base(message, inner)
    {
    }
  }

  /// <summary>
  /// The server has an older state than before, e.g. because a backup was restored. Access stops until
  /// the user accepts that state, see <see cref="IAnTaSyncStateStore.Reset"/>.
  /// </summary>
  public class AnTaSyncRolledBackException : IOException
  {
    public AnTaSyncRolledBackException() : base("The AnTaSync server has an older state than before. It may have been restored from a backup "
      + "or tampered with. Export the database if it contains recent changes, then select AnTaSync under \"Open file\" to continue.")
    {
    }
  }

  /// <summary>
  /// Key derivation and encryption of the AnTaSync protocol, version 1.
  /// </summary>
  public sealed class AnTaSyncCrypto
  {
    public const int MasterKeySize = 32;
    public const int ChunkSize = 4 * 1024 * 1024;
    private const int NonceSize = 12;
    private const int TagSize = 16;

    private readonly byte[] _pathIdKey;
    private readonly byte[] _chunkIdKey;
    private readonly byte[] _chunkKeyKey;
    private readonly byte[] _metadataKey;
    private readonly byte[] _deviceNameKey;

    public string VaultId { get; }

    public AnTaSyncCrypto(byte[] masterKey)
    {
      if (masterKey.Length != MasterKeySize)
        throw new ArgumentException("The master key must have 32 bytes.", nameof(masterKey));

      byte[] Derive(string label, int length) => HKDF.DeriveKey(HashAlgorithmName.SHA256, masterKey, length,
        salt: Encoding.UTF8.GetBytes("antasync/v1"), info: Encoding.UTF8.GetBytes(label));

      VaultId = Convert.ToHexString(Derive("vault-id", 16)).ToLowerInvariant();
      _pathIdKey = Derive("path-id", 32);
      _chunkIdKey = Derive("chunk-id", 32);
      _chunkKeyKey = Derive("chunk-key", 32);
      _metadataKey = Derive("metadata", 32);
      _deviceNameKey = Derive("device-name", 32);
    }

    public string FileId(string path) => Base64Url.Encode(HMACSHA256.HashData(_pathIdKey, Encoding.UTF8.GetBytes(path)));

    public string ChunkId(ReadOnlySpan<byte> plaintext) => Base64Url.Encode(HMACSHA256.HashData(_chunkIdKey, plaintext));

    public byte[] SealChunk(string chunkId, ReadOnlySpan<byte> plaintext)
    {
      byte[] id = Base64Url.Decode(chunkId);
      return Seal(HMACSHA256.HashData(_chunkKeyKey, id), plaintext, id);
    }

    public byte[] OpenChunk(string chunkId, byte[] body)
    {
      byte[] id = Base64Url.Decode(chunkId);
      byte[] plaintext = Open(HMACSHA256.HashData(_chunkKeyKey, id), body, id);
      if (ChunkId(plaintext) != chunkId)
        throw new AnTaSyncIntegrityException("The content of a block does not match its id.");
      return plaintext;
    }

    public string SealMetadata(string fileId, long revision, byte[] json) =>
      Base64Url.Encode(Seal(_metadataKey, json, MetadataAad(fileId, revision)));

    public byte[] OpenMetadata(string fileId, long revision, string meta) =>
      Open(_metadataKey, Base64Url.Decode(meta), MetadataAad(fileId, revision));

    /// <summary>Device ids are chosen by the device itself.</summary>
    public static string NewDeviceId() => Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();

    public string SealDeviceName(string name, string deviceId) =>
      Base64Url.Encode(Seal(_deviceNameKey, Encoding.UTF8.GetBytes(name), DeviceNameAad(deviceId)));

    public string OpenDeviceName(string encName, string deviceId) =>
      Encoding.UTF8.GetString(Open(_deviceNameKey, Base64Url.Decode(encName), DeviceNameAad(deviceId)));

    private static byte[] DeviceNameAad(string deviceId) => Encoding.UTF8.GetBytes("antasync/v1/device-name\0" + deviceId);

    private static byte[] MetadataAad(string fileId, long revision) =>
      Encoding.UTF8.GetBytes(FormattableString.Invariant($"antasync/v1/meta\0{fileId}\0{revision}"));

    private static byte[] Seal(byte[] key, ReadOnlySpan<byte> plaintext, byte[] aad)
    {
      byte[] result = new byte[NonceSize + plaintext.Length + TagSize];
      RandomNumberGenerator.Fill(result.AsSpan(0, NonceSize));
      using var aes = new AesGcm(key, TagSize);
      aes.Encrypt(result.AsSpan(0, NonceSize), plaintext, result.AsSpan(NonceSize, plaintext.Length),
        result.AsSpan(NonceSize + plaintext.Length), aad);
      return result;
    }

    private static byte[] Open(byte[] key, byte[] body, byte[] aad)
    {
      if (body.Length < NonceSize + TagSize)
        throw new AnTaSyncIntegrityException("Encrypted data is too short.");
      byte[] plaintext = new byte[body.Length - NonceSize - TagSize];
      using var aes = new AesGcm(key, TagSize);
      try
      {
        aes.Decrypt(body.AsSpan(0, NonceSize), body.AsSpan(NonceSize, plaintext.Length),
          body.AsSpan(NonceSize + plaintext.Length), plaintext, aad);
      }
      catch (CryptographicException e)
      {
        throw new AnTaSyncIntegrityException("Encrypted data was changed or belongs to another vault.", e);
      }
      return plaintext;
    }
  }

  internal static class Base64Url
  {
    public static string Encode(ReadOnlySpan<byte> data) =>
      Convert.ToBase64String(data).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static byte[] Decode(string text)
    {
      string base64 = text.Replace('-', '+').Replace('_', '/');
      try
      {
        return Convert.FromBase64String(base64.PadRight((base64.Length + 3) / 4 * 4, '='));
      }
      catch (FormatException e)
      {
        throw new AnTaSyncIntegrityException("Invalid Base64url data.", e);
      }
    }
  }
}
