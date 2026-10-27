using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace AccessGateway.Admin.Api
{
    /// <summary>
    /// Identificador interno (16 bytes) que amarra o CPF cifrado ao perfil <c>iss</c> + <c>sub</c> (entra no dado autenticado do AES-GCM): o registro só decifra para o MESMO emissor+subject.
    /// Determinístico e derivado só de valores já públicos para o próprio aplicativo; não é um identificador de pessoa.
    /// </summary>
    public static class ProfileSubjectId
    {
        public static Guid For(string issuer, string subject)
        {
            var hash = SHA256.HashData(Encoding.UTF8.GetBytes("agw-profile-v1\0" + issuer + "\0" + subject));
            return new Guid(hash.AsSpan(0, 16));
        }
    }

    public static partial class AdminApiApp
    {
        private static void MapProfileEndpoints(WebApplication app)
        {
            // ---------- perfil compartilhado do usuário AUTENTICADO (T09.10.8) ----------
            // Token de ACESSO do Authelia com a audience de perfil (nunca a administrativa, a de autorização nem id_token), de um cliente listado em Profile:Clients. A pessoa vem SÓ do token
            // (iss + sub validados): não há id, e-mail ou CPF na URL e nenhum parâmetro seleciona outra pessoa. Cada cliente só enxerga os atributos que lhe foram concedidos.
            app.MapGet("/api/me", async (HttpContext http, [FromKeyedServices("write")] UserProfileStore store, ICpfRecoverer recoverer, IOptions<AdminApiOptions> options, ILoggerFactory lf, CancellationToken ct) =>
            {
                NoStore(http);
                if (http.Request.Query.Count > 0) return Problem(400, "invalid-query", "Este recurso não aceita parâmetros: ele devolve sempre o usuário do token.");
                if (!TryProfileCaller(http, options.Value, out var iss, out var sub, out var attributes)) return Problem(403, "forbidden", "Identidade do token não identificada.");

                var body = new Dictionary<string, object?> { ["issuer"] = iss, ["subject"] = sub };
                if (attributes.Contains(AdminApiOptions.ProfileOptions.AttributeCpf)) // sem a permissão específica, o campo nem é lido do banco, muito menos decifrado
                {
                    try
                    {
                        var stored = await store.GetCpfAsync(iss, sub, ct);
                        body["cpfRegistered"] = stored is not null;
                        if (stored is not null) body["cpf"] = recoverer.Recover(stored.Ciphertext, stored.KeyId, ProfileSubjectId.For(iss, sub)).Digits;
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        lf.CreateLogger("AdminApi").LogWarning("profile-read result=Failure exception={ExceptionType}", e.GetType().Name); // nunca o CPF, o emissor ou o subject
                        return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                    }
                }

                lf.CreateLogger("AdminApi").LogInformation("profile-read cpf={Cpf}", body.ContainsKey("cpf") ? "returned" : body.ContainsKey("cpfRegistered") ? "absent" : "not-authorized");
                return Results.Json(body);
            }).RequireAuthorization(AdminApiPolicies.Profile).WithMetadata(new AdminRateLimitedMarker());

            // O CPF viaja SÓ no corpo (nunca na URL). Registro único: a própria pessoa não troca um CPF já registrado (a correção é administrativa).
            app.MapPut("/api/me/cpf", async (HttpContext http, [FromKeyedServices("write")] UserProfileStore store, ICpfProtector protector, IOptions<AdminApiOptions> options, ILoggerFactory lf, CancellationToken ct) =>
            {
                NoStore(http);
                if (http.Request.Query.Count > 0) return Problem(400, "invalid-query", "Este recurso não aceita parâmetros.");
                if (!TryProfileCaller(http, options.Value, out var iss, out var sub, out var attributes)) return Problem(403, "forbidden", "Identidade do token não identificada.");
                if (!attributes.Contains(AdminApiOptions.ProfileOptions.AttributeCpfWrite)) return Problem(403, "forbidden-attribute", "Este cliente não pode cadastrar o CPF.");

                var root = await ReadBody(http, ct);
                if (root is null) return Problem(400, "invalid-request", "Corpo da requisição inválido.");
                string? raw = null;
                foreach (var p in root.Value.EnumerateObject())
                {
                    if (p.Name != "cpf") return Problem(400, "forbidden-field", "Campo não permitido neste endpoint."); // identificadores de outra pessoa nunca são aceitos
                    raw = JsonText(p.Value);
                }

                var cpf = Cpf.Create(raw);
                if (!cpf.IsSuccess) return Results.Json(new ProblemDetails
                {
                    Status = 400, Title = "CPF inválido.", Type = "urn:accessgateway:problem:validation",
                    Extensions = { ["errors"] = new[] { new { field = "cpf", code = cpf.Errors[0].Code.ToString() } } }, // campo + código, nunca o valor
                }, statusCode: 400, contentType: "application/problem+json");

                ProfileCpfOutcome outcome;
                try
                {
                    var protectedCpf = protector.Protect(cpf.Value, ProfileSubjectId.For(iss, sub));
                    outcome = await store.RegisterCpfAsync(iss, sub, new StoredProfileCpf(protectedCpf.Ciphertext.ToArray(), protectedCpf.KeyId, protectedCpf.UniquenessHmac.ToArray()), ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogWarning("profile-cpf result=Failure exception={ExceptionType}", e.GetType().Name);
                    return Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte o perfil antes de repetir.");
                }

                lf.CreateLogger("AdminApi").LogInformation("profile-cpf result={Result}", outcome);
                return outcome switch
                {
                    ProfileCpfOutcome.Registered => Results.Json(new { cpfRegistered = true }, statusCode: 201),
                    ProfileCpfOutcome.Unchanged => Results.Json(new { cpfRegistered = true }),
                    ProfileCpfOutcome.AlreadyRegistered => Problem(409, "cpf-already-registered", "Já existe um CPF registrado neste perfil. Para alterá-lo procure o administrador."),
                    _ => Problem(409, "cpf-in-use", "Não foi possível registrar este CPF."), // não revela de quem ele é
                };
            }).RequireAuthorization(AdminApiPolicies.Profile).WithMetadata(new AdminRateLimitedMarker());
        }

        private static void NoStore(HttpContext http)
        {
            http.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
            http.Response.Headers.Pragma = "no-cache";
            http.Response.Headers.Vary = "Authorization";
        }

        /// <summary>Identidade (iss+sub) e atributos concedidos AO CLIENTE do token. Cliente sem entrada na configuração não chega aqui (a política já o recusou).</summary>
        private static bool TryProfileCaller(HttpContext http, AdminApiOptions options, out string issuer, out string subject, out HashSet<string> attributes)
        {
            issuer = http.User.FindFirst("iss")?.Value ?? "";
            subject = http.User.FindFirst("sub")?.Value ?? "";
            attributes = ProfileClient(http.User, options)?.Attributes.ToHashSet(StringComparer.Ordinal) ?? [];
            return OidcRules.ValidateIssuer(issuer) is null && OidcRules.ValidateSubject(subject) is null;
        }

        /// <summary>Cliente listado (client_id, ou azp na falta dele); se ambos existem devem concordar. Duplicatas ou contradições falham fechadas.</summary>
        internal static AdminApiOptions.ProfileClientOptions? ProfileClient(System.Security.Claims.ClaimsPrincipal user, AdminApiOptions options)
        {
            var clients = user.FindAll("client_id").ToArray();
            var parties = user.FindAll("azp").ToArray();
            if (clients.Length > 1 || parties.Length > 1) return null;
            var clientId = clients.SingleOrDefault()?.Value ?? parties.SingleOrDefault()?.Value;
            if (parties.Length == 1 && !string.Equals(parties[0].Value, clientId, StringComparison.Ordinal)) return null;
            return clientId is null ? null : options.Profile.Clients.FirstOrDefault(c => string.Equals(c.ClientId, clientId, StringComparison.Ordinal));
        }
    }
}
