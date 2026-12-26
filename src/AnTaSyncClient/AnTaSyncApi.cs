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


using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json.Serialization.Metadata;

namespace AnTaSync.Client
{
  /// <summary>The server refused a request. <see cref="Code"/> is the error code of the protocol.</summary>
  public class AnTaSyncServerException : IOException
  {
    public HttpStatusCode Status { get; }
    public string? Code { get; }

    public AnTaSyncServerException(HttpStatusCode status, string? code) : base(Describe(status, code))
    {
      Status = status;
      Code = code;
    }

    private static string Describe(HttpStatusCode status, string? code) => code switch
    {
      "unauthorized" => "This device is not (or no longer) connected to the AnTaSync vault. Please pair it again.",
      "invalid-invite" => "The pairing code has expired or was already used. Please create a new one.",
      "storage-full" => "The AnTaSync server has no space left.",
      "quota-exceeded" => "The storage space of this AnTaSync vault is used up.",
      "not-approved" => "The administrator of the AnTaSync server has not approved this vault yet or has locked it.",
      _ => $"The AnTaSync server answered with an error: {(int)status} {code}"
    };
  }

  /// <summary>HTTP calls of the AnTaSync protocol. Only transports data that is already encrypted.</summary>
  internal sealed class AnTaSyncApi
  {
    //a redirect could send the device token to another server
    private static readonly HttpClient Http = new(new HttpClientHandler { AllowAutoRedirect = false })
    {
      Timeout = TimeSpan.FromMinutes(2)
    };

    private readonly string _baseUrl;
    private readonly string? _token;

    public AnTaSyncApi(string server, string? token)
    {
      _baseUrl = server.TrimEnd('/') + "/v1/";
      _token = token;
    }

    public Task<JoinResponse> JoinAsync(JoinRequest request, CancellationToken ct) =>
      SendAsync(HttpMethod.Post, "join", JsonContent.Create(request, AnTaSyncJson.Default.JoinRequest), AnTaSyncJson.Default.JoinResponse, ct);

    public async Task DeleteDeviceAsync(string deviceId, CancellationToken ct)
    {
      using var response = await SendAsync(HttpMethod.Delete, "devices/" + deviceId, null, ct).ConfigureAwait(false);
    }

    /// <param name="epoch">the value that came with the cursor, may be empty; null when starting from 0</param>
    public Task<ChangesResponse> GetChangesAsync(long since, string? epoch, CancellationToken ct) =>
      SendAsync(HttpMethod.Get, FormattableString.Invariant($"changes?since={since}") + (epoch == null ? "" : "&epoch=" + Uri.EscapeDataString(epoch)),
        null, AnTaSyncJson.Default.ChangesResponse, ct);

    /// <summary>Returns null if the file has never existed.</summary>
    public async Task<FileVersion?> GetFileAsync(string fileId, CancellationToken ct)
    {
      try
      {
        return await SendAsync(HttpMethod.Get, "files/" + fileId, null, AnTaSyncJson.Default.FileVersion, ct).ConfigureAwait(false);
      }
      catch (AnTaSyncServerException e) when (e.Code == "not-found")
      {
        return null;
      }
    }

    public Task<PutFileResponse> PutFileAsync(string fileId, PutFileRequest request, CancellationToken ct) =>
      SendAsync(HttpMethod.Put, "files/" + fileId, JsonContent.Create(request, AnTaSyncJson.Default.PutFileRequest), AnTaSyncJson.Default.PutFileResponse, ct);

    public async Task<string[]> GetMissingChunksAsync(IEnumerable<string> ids, CancellationToken ct) =>
      (await SendAsync(HttpMethod.Post, "chunks/missing", JsonContent.Create(new MissingRequest(ids), AnTaSyncJson.Default.MissingRequest),
        AnTaSyncJson.Default.MissingResponse, ct).ConfigureAwait(false)).Missing;

    public async Task PutChunkAsync(string id, byte[] body, CancellationToken ct)
    {
      var content = new ByteArrayContent(body);
      content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
      using var response = await SendAsync(HttpMethod.Put, "chunks/" + id, content, ct).ConfigureAwait(false);
    }

    public async Task<byte[]> GetChunkAsync(string id, CancellationToken ct)
    {
      using var response = await SendAsync(HttpMethod.Get, "chunks/" + id, null, ct).ConfigureAwait(false);
      return await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
    }

    private async Task<T> SendAsync<T>(HttpMethod method, string path, HttpContent? content, JsonTypeInfo<T> type, CancellationToken ct)
    {
      using var response = await SendAsync(method, path, content, ct).ConfigureAwait(false);
      return await response.Content.ReadFromJsonAsync(type, ct).ConfigureAwait(false)
        ?? throw new AnTaSyncIntegrityException("The server sent an empty answer.");
    }

    private async Task<HttpResponseMessage> SendAsync(HttpMethod method, string path, HttpContent? content, CancellationToken ct)
    {
      using var request = new HttpRequestMessage(method, _baseUrl + path) { Content = content };
      if (_token != null)
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);

      var response = await Http.SendAsync(request, ct).ConfigureAwait(false);
      if (response.IsSuccessStatusCode)
        return response;

      using (response)
      {
        string? code = null;
        try
        {
          code = (await response.Content.ReadFromJsonAsync(AnTaSyncJson.Default.ErrorResponse, ct).ConfigureAwait(false))?.Error;
        }
        catch (System.Text.Json.JsonException)
        {
          //e.g. the error page of a reverse proxy, the status has to do
        }
        throw new AnTaSyncServerException(response.StatusCode, code);
      }
    }
  }
}
