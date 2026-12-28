using System.Text.Json;
using AccessGateway.Identity;
using AccessGateway.Identity.Persistence;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace AccessGateway.Admin.Api
{
    /// <summary>Decisão de autorização da identidade AUTENTICADA para uma aplicação. Sem dados pessoais, sem permissões de terceiros.</summary>
    public sealed record AuthorizationResponse(string ApplicationKey, bool Allowed, string? AccessLevel);

    public sealed record OidcLinkResponse(string Issuer, string Subject, DateTimeOffset CreatedAt);

    public sealed record OidcLinksResponse(Guid PersonId, IReadOnlyList<OidcLinkResponse> Items);

    public sealed record OidcLinkChangedResponse(Guid PersonId, string Issuer, bool Changed, string Message);

    public static partial class AdminApiApp
    {
        private static void MapAuthorizationEndpoints(WebApplication app)
        {
            // ---------- consulta de autorização (aplicações consumidoras) ----------
            // Token de ACESSO do Authelia com a audience de autorização (nunca a administrativa nem id_token), de um cliente permitido. A identidade vem SÓ do token (iss + sub validados):
            // não há parâmetro para consultar outra pessoa. Qualquer resposta diferente de 200 {allowed:true} deve ser tratada como NEGADO pelo consumidor.
            app.MapGet("/api/authorization/me/applications/{applicationKey}", async (string applicationKey, HttpContext http, AuthorizationReader reader, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
                http.Response.Headers.Pragma = "no-cache";
                http.Response.Headers.Vary = "Authorization";
                var iss = http.User.FindFirst("iss")?.Value;
                var sub = http.User.FindFirst("sub")?.Value;
                if (string.IsNullOrEmpty(iss) || string.IsNullOrEmpty(sub)) return Problem(403, "forbidden", "Identidade do token não identificada.");
                if (ApplicationRules.ValidateKey(applicationKey) is { Code: "Required" or "Invalid" }) return Problem(400, "invalid-application-key", "Chave de aplicação inválida.");
                AccessLevel minimum = AccessLevel.User;
                foreach (var key in http.Request.Query.Keys)
                {
                    if (key != "minimumLevel") return Problem(400, "invalid-query", "Parâmetro de consulta não permitido.");
                    var v = http.Request.Query[key];
                    if (v.Count != 1 || v[0] is not ("User" or "Admin")) return Problem(400, "invalid-query", "minimumLevel deve ser User ou Admin.");
                    minimum = Enum.Parse<AccessLevel>(v[0]!);
                }

                AuthorizationDecision decision;
                try
                {
                    decision = await reader.DecideAsync(iss, sub, applicationKey, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogWarning("authz-decision result=StorageFailure"); // sem emissor, subject nem chave
                    return Problem(503, "unavailable", "Serviço de autorização indisponível. Trate como acesso NEGADO.");
                }

                // Admin da aplicação satisfaz User da MESMA aplicação; User não satisfaz Admin. accessLevel só aparece quando permitido.
                var allowed = decision.Allowed && decision.Level is { } lvl && (lvl == AccessLevel.Admin || minimum == AccessLevel.User);
                lf.CreateLogger("AdminApi").LogInformation("authz-decision allowed={Allowed} reason={Reason}", allowed, allowed ? AccessReason.Granted : decision.Allowed ? "InsufficientLevel" : decision.Reason);
                return Results.Json(new AuthorizationResponse(applicationKey, allowed, allowed ? decision.Level!.Value.ToString() : null));
            }).RequireAuthorization(AdminApiPolicies.Authorization).WithMetadata(new AdminRateLimitedMarker());

            // ---------- administração dos vínculos OIDC ↔ PersonId ----------
            var admin = app.MapGroup("/api/admin").RequireAuthorization(AdminApiPolicies.Admin).WithMetadata(new AdminRateLimitedMarker());

            admin.MapGet("/users/{id}/oidc-links", async (string id, HttpContext http, [FromKeyedServices("read")] OidcLinkStore store, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return Problem(400, "invalid-id", "Identificador inválido.");
                try
                {
                    var items = await store.ListAsync(personId, ct);
                    return items is null ? Problem(404, "not-found", "Identidade não encontrada.") : Results.Json(new OidcLinksResponse(personId, items.Select(i => new OidcLinkResponse(i.Issuer, i.Subject, i.CreatedAt)).ToArray()));
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                }
            });

            admin.MapPut("/users/{id}/oidc-link", async (string id, HttpContext http, [FromKeyedServices("write")] OidcLinkStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var entry = Actor(http, AdminAuditOperation.LinkOidcIdentity);
                if (entry is null) return Unidentified();
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                var root = await ReadBody(http, ct);
                if (root is null) return await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.ValidationRejected, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                string? issuer = null, subject = null;
                foreach (var p in root.Value.EnumerateObject())
                {
                    switch (p.Name)
                    {
                        case "issuer": issuer = JsonText(p.Value); break;
                        case "subject": subject = JsonText(p.Value); break;
                        default: // e-mail, username, cpf, personId…: o vínculo é só emissor + subject, explícitos
                            return await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.ValidationRejected, "ForbiddenField", Problem(400, "forbidden-field", "Campo não permitido neste endpoint."));
                    }
                }

                var errors = new[] { OidcRules.ValidateIssuer(issuer), OidcRules.ValidateSubject(subject) }.OfType<CatalogError>().ToList();
                if (errors.Count > 0) return await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.ValidationRejected, "Validation", ValidationProblem(errors));
                OidcLinkOutcome outcome;
                try
                {
                    outcome = await store.LinkAsync(personId, issuer!, subject!, entry, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-oidc-link result=StorageFailure");
                    return await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte os vínculos antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-oidc-link result={Result}", outcome); // sem emissor nem subject
                return outcome switch
                {
                    OidcLinkOutcome.Created => Results.Json(new OidcLinkChangedResponse(personId, issuer!, true, "Vínculo criado. A identidade OIDC passa a ser resolvida para este PersonId; o acesso a aplicações continua dependendo de status Active, aplicação habilitada e permissão."), statusCode: 201),
                    OidcLinkOutcome.Unchanged => await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.NoChanges, "NoChanges", Results.Json(new OidcLinkChangedResponse(personId, issuer!, false, "Nenhuma alteração: o vínculo já existia."))),
                    OidcLinkOutcome.PersonNotFound => await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.NotFound, "PersonNotFound", Problem(404, "person-not-found", "Identidade não encontrada.")),
                    OidcLinkOutcome.IdentityInUse => await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.Conflict, "OidcIdentityInUse", Problem(409, "oidc-identity-in-use", "Esta identidade OIDC já está vinculada a outra pessoa.")),
                    _ => await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.Conflict, "PersonAlreadyLinked", Problem(409, "person-already-linked", "Esta pessoa já tem outro vínculo com este emissor; remova-o antes.")),
                };
            });

            admin.MapDelete("/users/{id}/oidc-link", async (string id, HttpContext http, [FromKeyedServices("write")] OidcLinkStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var entry = Actor(http, AdminAuditOperation.UnlinkOidcIdentity);
                if (entry is null) return Unidentified();
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                var q = http.Request.Query["issuer"];
                if (http.Request.Query.Keys.Any(k => k != "issuer") || q.Count != 1 || OidcRules.ValidateIssuer(q[0]) is not null)
                    return await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.ValidationRejected, "Validation", Problem(400, "invalid-query", "Informe o emissor (issuer) a desvincular."));
                OidcLinkOutcome outcome;
                try
                {
                    outcome = await store.UnlinkAsync(personId, q[0]!, entry, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte os vínculos antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-oidc-unlink result={Result}", outcome);
                return outcome switch
                {
                    OidcLinkOutcome.Removed => Results.Json(new OidcLinkChangedResponse(personId, q[0]!, true, "Vínculo removido. A identidade OIDC deixa de ser resolvida e perde qualquer acesso a aplicações.")),
                    OidcLinkOutcome.NotLinked => await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.NoChanges, "NoChanges", Results.Json(new OidcLinkChangedResponse(personId, q[0]!, false, "Nenhuma alteração: não havia vínculo."))),
                    _ => await RefuseApp(audit, lf, entry, personId, null, AdminAuditResult.NotFound, "PersonNotFound", Problem(404, "person-not-found", "Identidade não encontrada.")),
                };
            });
        }
    }
}
