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


using System.Text.Json;
using System.Text.Json.Serialization;

namespace AnTaSync.Client
{
  /// <summary>
  /// Everything needed to access a vault. Contains the master key, so it must only be stored encrypted.
  /// </summary>
  /// <param name="DeviceId">null if this device was paired with a version that did not remember it</param>
  public sealed record AnTaSyncAccount(string Server, byte[] MasterKey, string Token, string DeviceName, string? DeviceId = null)
  {
    /// <summary>
    /// Stays the same when this device is paired again, so that stored paths remain valid. The start of
    /// the vault id is enough to tell the vaults of a server apart and keeps the displayed path short.
    /// </summary>
    [JsonIgnore]
    public string Id => AnTaSyncPath.BuildAccountId(new Uri(Server), new AnTaSyncCrypto(MasterKey).VaultId.Substring(0, 8));

    public byte[] Serialize() => JsonSerializer.SerializeToUtf8Bytes(this, AnTaSyncJson.Default.AnTaSyncAccount);

    public static AnTaSyncAccount Deserialize(byte[] data) =>
      JsonSerializer.Deserialize(data, AnTaSyncJson.Default.AnTaSyncAccount) ?? throw new FormatException("Empty account");
  }

  /// <summary>
  /// The text or QR code that an already connected device shows to add another one. It contains the
  /// master key: only accept it when the user enters or scans it, never from a link or another app.
  /// </summary>
  public sealed record AnTaSyncPairingCode(Uri Server, byte[] MasterKey, string Invite)
  {
    private const string Prefix = "antasync1:";

    /// <summary>The device token would be readable on the network. File contents stay encrypted anyway.</summary>
    public bool IsInsecure => Server.Scheme != Uri.UriSchemeHttps && !Server.IsLoopback;

    /// <exception cref="FormatException"/>
    public static AnTaSyncPairingCode Parse(string code)
    {
      //line breaks and blanks may get in when copying
      code = string.Concat(code.Where(c => !char.IsWhiteSpace(c)));
      if (!code.StartsWith(Prefix, StringComparison.Ordinal))
        throw new FormatException("This is not an AnTaSync pairing code.");
      try
      {
        var content = JsonSerializer.Deserialize(Base64Url.Decode(code.Substring(Prefix.Length)), AnTaSyncJson.Default.PairingContent);
        if (content?.Server == null || content.Key == null || string.IsNullOrEmpty(content.Invite))
          throw new FormatException("The pairing code is incomplete.");
        byte[] key = Base64Url.Decode(content.Key);
        if (key.Length != AnTaSyncCrypto.MasterKeySize
            || !Uri.TryCreate(content.Server, UriKind.Absolute, out var server)
            || (server.Scheme != Uri.UriSchemeHttps && server.Scheme != Uri.UriSchemeHttp)
            || server.UserInfo != "")
          throw new FormatException("The pairing code is invalid.");
        return new AnTaSyncPairingCode(server, key, content.Invite);
      }
      catch (Exception e) when (e is JsonException or AnTaSyncIntegrityException)
      {
        throw new FormatException("The pairing code is incomplete or damaged.", e);
      }
    }
  }

  internal sealed record PairingContent(
    [property: JsonPropertyName("s")] string? Server,
    [property: JsonPropertyName("k")] string? Key,
    [property: JsonPropertyName("i")] string? Invite);

  internal sealed record FileMetadata
  {
    public required string Path { get; init; }
    public required long Size { get; init; }
    public required long Modified { get; init; }
    public required string[] Chunks { get; init; }
    public string? Device { get; init; }
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool Deleted { get; init; }

    /// <summary>Fields of later protocol versions, which have to survive a change made here.</summary>
    [JsonExtensionData]
    public Dictionary<string, JsonElement>? Unknown { get; set; }
  }

  internal sealed record JoinRequest(string Invite, string VaultId, string DeviceId, string EncName);
  internal sealed record JoinResponse(string Token);
  internal sealed record FileVersion(string FileId, long Rev, string Meta);
  internal sealed record ChangesResponse(FileVersion[] Changes, long Cursor, string? Epoch, bool More, long Head);
  internal sealed record PutFileRequest(long BaseRev, string Meta, string[] Chunks);
  internal sealed record PutFileResponse(long Rev);
  internal sealed record MissingRequest(IEnumerable<string> Ids);
  internal sealed record MissingResponse(string[] Missing);
  internal sealed record ErrorResponse(string? Error);

  //generated serializers keep working when the app is trimmed
  [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
  [JsonSerializable(typeof(AnTaSyncAccount))]
  [JsonSerializable(typeof(PairingContent))]
  [JsonSerializable(typeof(FileMetadata))]
  [JsonSerializable(typeof(JoinRequest))]
  [JsonSerializable(typeof(JoinResponse))]
  [JsonSerializable(typeof(FileVersion))]
  [JsonSerializable(typeof(ChangesResponse))]
  [JsonSerializable(typeof(PutFileRequest))]
  [JsonSerializable(typeof(PutFileResponse))]
  [JsonSerializable(typeof(MissingRequest))]
  [JsonSerializable(typeof(MissingResponse))]
  [JsonSerializable(typeof(ErrorResponse))]
  internal sealed partial class AnTaSyncJson : JsonSerializerContext
  {
  }
}
