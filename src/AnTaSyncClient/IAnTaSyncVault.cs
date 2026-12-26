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


namespace AnTaSync.Client
{
  /// <summary>
  /// A file or folder in an AnTaSync vault, as seen after decryption on this device.
  /// </summary>
  /// <param name="Path">path relative to the vault root, separated by '/', without leading slash</param>
  /// <param name="Version">opaque version of the content; null for folders</param>
  public sealed record AnTaSyncEntry(string Path, bool IsDirectory, long Size, DateTime LastModifiedUtc, string? Version)
  {
    public string Name => Path.Substring(Path.LastIndexOf('/') + 1);
  }

  /// <summary>
  /// Access to the decrypted view of one AnTaSync account. All encryption happens behind this
  /// interface, the server only ever receives ciphertext.
  /// </summary>
  public interface IAnTaSyncVault
  {
    /// <summary>Lists the direct children of a folder ("" is the vault root).</summary>
    Task<IReadOnlyList<AnTaSyncEntry>> ListAsync(string folder, CancellationToken ct = default);

    /// <summary>Returns the entry, or null if nothing exists at the path.</summary>
    Task<AnTaSyncEntry?> FindAsync(string path, CancellationToken ct = default);

    /// <exception cref="FileNotFoundException"/>
    Task<(byte[] Content, string Version)> ReadAsync(string path, CancellationToken ct = default);

    /// <summary>
    /// Writes a file if its current version is still <paramref name="expectedVersion"/>
    /// (null: the file must not exist yet). Returns the new version.
    /// </summary>
    /// <exception cref="AnTaSyncConflictException"/>
    Task<string> WriteAsync(string path, byte[] content, string? expectedVersion, CancellationToken ct = default);

    Task CreateFolderAsync(string path, CancellationToken ct = default);

    Task DeleteAsync(string path, CancellationToken ct = default);
  }

  /// <summary>Another device changed the file since it was last read here.</summary>
  public class AnTaSyncConflictException : IOException
  {
    public AnTaSyncConflictException(string path)
      : base($"\"{path}\" was changed on another device in the meantime.")
    {
    }
  }
}
