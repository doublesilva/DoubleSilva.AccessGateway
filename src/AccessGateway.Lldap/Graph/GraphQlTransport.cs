using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;

namespace AccessGateway.Lldap.Graph;

/// <summary>POST /api/graphql com token, prazo próprio, reautenticação e classificação de falhas (leitura × escrita).</summary>
internal sealed class GraphQlTransport(HttpClient http, LldapGraphQlOptions options, AdminSession session)
{
    private readonly Uri _endpoint = new(options.BaseUri, "api/graphql");

    public async Task<JsonElement> ExecuteAsync(string operation, bool isWrite, string query, object? variables, CancellationToken ct)
    {
        for (var attempt = 0; ; attempt++)
        {
            var token = await session.GetTokenAsync(operation, isWrite, ct);
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            cts.CancelAfter(options.RequestTimeout);
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, _endpoint) { Content = JsonContent.Create(new { query, variables }) };
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
                using var response = await http.SendAsync(request, cts.Token);

                if (response.StatusCode == HttpStatusCode.Unauthorized)
                {
                    session.Invalidate(token); // token expirado/invalidado: nada foi aplicado, reautenticar e repetir UMA vez é seguro
                    if (attempt == 0) continue;
                    throw Failures.Simple(LldapErrorKind.InvalidCredentials, operation, isWrite);
                }

                if (response.StatusCode == HttpStatusCode.Forbidden)
                    throw Failures.Simple(LldapErrorKind.PermissionDenied, operation, isWrite);

                var text = await response.Content.ReadAsStringAsync(cts.Token);
                JsonElement json;
                try
                {
                    using var doc = JsonDocument.Parse(text);
                    json = doc.RootElement.Clone();
                }
                catch (JsonException)
                {
                    throw Failures.Transport(operation, isWrite, provenNotSent: false, new InvalidDataException("Resposta não JSON."));
                }

                if (json.ValueKind == JsonValueKind.Object && json.TryGetProperty("errors", out var errors) && errors.GetArrayLength() > 0)
                    throw Failures.FromGraphQl(operation, isWrite, errors[0].GetProperty("message").GetString() ?? string.Empty);

                if ((int)response.StatusCode >= 500)
                    throw Failures.Transport(operation, isWrite, provenNotSent: false, new InvalidDataException("Erro do servidor."));
                if (!response.IsSuccessStatusCode)
                    throw Failures.Simple(LldapErrorKind.Rejected, operation, isWrite);

                return json.GetProperty("data");
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                throw Failures.Timeout(operation, isWrite, requestMayHaveBeenSent: true);
            }
            catch (HttpRequestException e)
            {
                throw Failures.Transport(operation, isWrite, Failures.IsConnectFailure(e), e);
            }
        }
    }
}
