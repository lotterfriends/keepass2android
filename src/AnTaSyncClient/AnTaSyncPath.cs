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
  /// Location of a file inside an account: antasync://user@host/folder/file.kdbx.
  /// The path identifies the account but never contains a secret, because Keepass2Android displays
  /// it and stores it in the list of recent files.
  /// </summary>
  public sealed record AnTaSyncPath(string AccountId, string RelativePath)
  {
    public const string ProtocolId = "antasync";
    public const string Prefix = ProtocolId + "://";

    public bool IsRoot => RelativePath.Length == 0;

    public static AnTaSyncPath Parse(string path)
    {
      if (!path.StartsWith(Prefix, StringComparison.Ordinal))
        throw new FormatException("Not an AnTaSync path: " + path);

      string[] parts = path.Substring(Prefix.Length).Split('/', 2);
      if (parts[0].Length == 0)
        throw new FormatException("AnTaSync path without account: " + path);

      string relative = parts.Length > 1 ? parts[1] : "";
      var segments = relative.Split('/', StringSplitOptions.RemoveEmptyEntries);
      if (segments.Any(s => s is "." or ".."))
        throw new FormatException("Relative segments are not allowed: " + path);
      return new AnTaSyncPath(parts[0], string.Join('/', segments));
    }

    /// <summary>
    /// Builds the account id from the server address and the user name. The scheme is not part of
    /// the id, a path prefix of the server is.
    /// </summary>
    public static string BuildAccountId(Uri server, string userName)
    {
      string location = server.Authority + server.AbsolutePath.TrimEnd('/');
      return Uri.EscapeDataString(userName) + "@" + location.Replace("%", "%25").Replace("/", "%2F");
    }

    public AnTaSyncPath Child(string name) => this with { RelativePath = IsRoot ? name : RelativePath + "/" + name };

    public AnTaSyncPath Parent()
    {
      int slash = RelativePath.LastIndexOf('/');
      return this with { RelativePath = slash < 0 ? "" : RelativePath.Substring(0, slash) };
    }

    public string ToDisplayString() => Prefix + Uri.UnescapeDataString(AccountId) + (IsRoot ? "" : "/" + RelativePath);

    /// <summary>
    /// For lists and titles: leaves out the account, which the user can't recognize, if it is the only one.
    /// </summary>
    public string ToDisplayString(IEnumerable<string> pairedAccountIds) =>
      !IsRoot && pairedAccountIds.All(id => id == AccountId) ? Prefix + RelativePath : ToDisplayString();

    public override string ToString() => Prefix + AccountId + (IsRoot ? "" : "/" + RelativePath);
  }
}
