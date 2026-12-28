using System.Text.Json;
using AccessGateway.Identity;
using AccessGateway.Identity.Persistence;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.DependencyInjection;

namespace AccessGateway.Admin.Api
{
    /// <summary>Aplicação do catálogo (registro de AUTORIZAÇÃO; não é um cliente OIDC).</summary>
    public sealed record ApplicationResponse(Guid ApplicationId, string Key, string Name, string? Description, bool IsEnabled, long Version, DateTimeOffset CreatedAt, DateTimeOffset UpdatedAt);

    public sealed record ApplicationListResponse(IReadOnlyList<ApplicationResponse> Items, string Note);

    public sealed record ApplicationChangedResponse(ApplicationResponse Application, bool Changed, string Message);

    /// <summary>Vínculo (ou ausência) de uma identidade com uma aplicação. <c>Effective</c> é a REGRA local; <c>Projection</c> diz que nada foi projetado ao diretório nem à aplicação.</summary>
    public sealed record UserApplicationResponse(Guid ApplicationId, string Key, string Name, bool ApplicationEnabled, string? AccessLevel, long AccessVersion, bool Effective, string Reason);

    public sealed record UserApplicationsResponse(Guid PersonId, string IdentityStatus, IReadOnlyList<UserApplicationResponse> Items, string Projection, string Note);

    public sealed record AccessChangedResponse(Guid PersonId, Guid ApplicationId, string? AccessLevel, long AccessVersion, bool Changed, bool Created, bool Effective, string Reason, string Projection, string Message);

    public static partial class AdminApiApp
    {
        private const string ProjectionNote = "A decisão 'effective' é a regra de negócio no PostgreSQL. A projeção para o diretório e para as aplicações ainda não é executada: um vínculo salvo, por si só, não libera acesso em nenhuma aplicação.";

        private static ApplicationResponse ToResponse(ApplicationItem a) => new(a.ApplicationId, a.Key, a.Name, a.Description, a.IsEnabled, a.Version, a.CreatedAt, a.UpdatedAt);

        private static IResult ValidationProblem(IEnumerable<CatalogError> errors)
            => Results.Json(new ProblemDetails
            {
                Status = 400, Title = "Dados inválidos.", Type = "urn:accessgateway:problem:validation",
                Extensions = { ["errors"] = errors.Select(e => new { field = e.Field, code = e.Code }).ToArray() }, // campo + código, nunca o valor
            }, statusCode: 400, contentType: "application/problem+json");

        private static async Task<IResult> RefuseApp(AdminAuditWriter audit, ILoggerFactory lf, AdminAuditEntry entry, Guid? personId, Guid? applicationId, AdminAuditResult kind, string code, IResult response)
        {
            if (!await audit.RecordAttemptAsync(entry, kind, personId, code, CancellationToken.None, applicationId: applicationId))
                lf.CreateLogger("AdminApi").LogWarning("audit-write-failed result={Result}", kind);
            return response;
        }

        private static async Task<JsonElement?> ReadBody(HttpContext http, CancellationToken ct)
        {
            try
            {
                http.Features.Get<IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 4 * 1024;
                using var doc = await JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
                return doc.RootElement.ValueKind == JsonValueKind.Object ? doc.RootElement.Clone() : null;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return null;
            }
        }

        /// <summary>Texto simples: string, ausente → null; qualquer outro tipo vira marcador inválido (o validador recusa).</summary>
        private static string? JsonText(JsonElement e) => e.ValueKind switch { JsonValueKind.String => e.GetString(), JsonValueKind.Null => null, _ => "\u0000" };

        private static void MapApplicationEndpoints(WebApplication app)
        {
            var admin = app.MapGroup("/api/admin").RequireAuthorization(AdminApiPolicies.Admin).WithMetadata(new AdminRateLimitedMarker());

            // ---------- catálogo ----------
            admin.MapGet("/applications", async (HttpContext http, [FromKeyedServices("read")] ApplicationStore store, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                try
                {
                    var items = await store.ListAsync(ct);
                    lf.CreateLogger("AdminApi").LogInformation("admin-applications-list count={Count}", items.Count);
                    return Results.Json(new ApplicationListResponse(items.Select(ToResponse).ToArray(), "Catálogo de autorização: não provisiona clientes OIDC nem grupos do diretório."));
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                }
            });

            admin.MapPost("/applications", async (HttpContext http, [FromKeyedServices("write")] ApplicationStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var entry = Actor(http, AdminAuditOperation.CreateApplication);
                if (entry is null) return Unidentified();
                var root = await ReadBody(http, ct);
                if (root is null) return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                string? key = null, name = null, description = null;
                var enabled = true;
                foreach (var p in root.Value.EnumerateObject())
                {
                    switch (p.Name)
                    {
                        case "key": key = JsonText(p.Value); break;
                        case "name": name = JsonText(p.Value); break;
                        case "description": description = JsonText(p.Value); break;
                        case "isEnabled" when p.Value.ValueKind is JsonValueKind.True or JsonValueKind.False: enabled = p.Value.GetBoolean(); break;
                        default: // clientId, redirectUris, secret, groups, roles… — o catálogo não configura OIDC nem diretório
                            return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "ForbiddenField", Problem(400, "forbidden-field", "Campo não permitido neste endpoint."));
                    }
                }

                var errors = new[] { ApplicationRules.ValidateKey(key), ApplicationRules.ValidateName(name), ApplicationRules.ValidateDescription(description) }.OfType<CatalogError>().ToList();
                if (errors.Count > 0) return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "Validation", ValidationProblem(errors));
                ApplicationWriteResult result;
                try
                {
                    result = await store.CreateAsync(key!, name!.Trim(), ApplicationRules.NormalizeDescription(description), enabled, entry, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-application-create result=StorageFailure");
                    return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte o catálogo antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-application-create result={Result}", result.Outcome);
                if (result.Outcome == ApplicationWriteOutcome.KeyInUse) return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.Conflict, "KeyInUse", Problem(409, "application-key-in-use", "Já existe uma aplicação com esta chave."));
                return Results.Created($"/api/admin/applications/{result.Application!.ApplicationId}", new ApplicationChangedResponse(ToResponse(result.Application), true,
                    "Aplicação registrada no catálogo de autorização. Nenhum cliente OIDC, grupo ou permissão foi criado."));
            });

            admin.MapPut("/applications/{id}", async (string id, HttpContext http, [FromKeyedServices("write")] ApplicationStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var entry = Actor(http, AdminAuditOperation.UpdateApplication);
                if (entry is null) return Unidentified();
                if (!Guid.TryParse(id, out var applicationId) || applicationId == Guid.Empty) return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                var root = await ReadBody(http, ct);
                if (root is null) return await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.ValidationRejected, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                string? name = null, description = null;
                bool nameSet = false, descriptionSet = false;
                bool? enabled = null;
                long? version = null;
                foreach (var p in root.Value.EnumerateObject())
                {
                    switch (p.Name)
                    {
                        case "name": name = JsonText(p.Value); nameSet = true; break;
                        case "description": description = JsonText(p.Value); descriptionSet = true; break;
                        case "isEnabled" when p.Value.ValueKind is JsonValueKind.True or JsonValueKind.False: enabled = p.Value.GetBoolean(); break;
                        case "expectedVersion": version = p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt64(out var n) ? n : 0; break;
                        default: // inclusive "key": a chave é imutável
                            return await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.ValidationRejected, "ForbiddenField", Problem(400, "forbidden-field", "Campo não editável (a chave é imutável)."));
                    }
                }

                if (version is null or < 1) return await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.ValidationRejected, "InvalidVersion", Problem(400, "invalid-version", "expectedVersion é obrigatório e deve ser um inteiro positivo."));
                var errors = new[] { nameSet ? ApplicationRules.ValidateName(name) : null, descriptionSet ? ApplicationRules.ValidateDescription(description) : null }.OfType<CatalogError>().ToList();
                if (errors.Count > 0) return await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.ValidationRejected, "Validation", ValidationProblem(errors));
                ApplicationWriteResult result;
                try
                {
                    result = await store.UpdateAsync(applicationId, version.Value, new ApplicationPatch(name?.Trim(), nameSet, ApplicationRules.NormalizeDescription(description), descriptionSet, enabled), entry, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-application-update result=StorageFailure");
                    return await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte o catálogo antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-application-update result={Result}", result.Outcome);
                return result.Outcome switch
                {
                    ApplicationWriteOutcome.Done => Results.Json(new ApplicationChangedResponse(ToResponse(result.Application!), true, "Aplicação atualizada. Isto não altera permissões já gravadas nem o diretório; uma aplicação desabilitada deixa de conceder acesso efetivo.")),
                    ApplicationWriteOutcome.NoChanges => await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.NoChanges, "NoChanges",
                        Results.Json(new ApplicationChangedResponse(ToResponse(result.Application!), false, "Nenhuma alteração: os valores já estavam gravados."))),
                    ApplicationWriteOutcome.NotFound => await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.NotFound, "NotFound", Problem(404, "not-found", "Aplicação não encontrada.")),
                    _ => await RefuseApp(audit, lf, entry, null, applicationId, AdminAuditResult.VersionConflict, "VersionConflict", Problem(409, "version-conflict", "A aplicação foi alterada por outra operação (versão desatualizada). Consulte a versão atual; nada foi sobrescrito.")),
                };
            });

            // ---------- permissões por usuário ----------
            admin.MapGet("/users/{id}/applications", async (string id, HttpContext http, [FromKeyedServices("read")] ApplicationStore store, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return Problem(400, "invalid-id", "Identificador inválido.");
                UserApplicationsResult result;
                try
                {
                    result = await store.ListForPersonAsync(personId, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-user-applications found={Found} count={Count}", result.IdentityFound, result.Items.Count);
                if (!result.IdentityFound) return Problem(404, "not-found", "Identidade não encontrada.");
                return Results.Json(new UserApplicationsResponse(personId, result.IdentityStatus.ToString(),
                    result.Items.Select(i => new UserApplicationResponse(i.Application.ApplicationId, i.Application.Key, i.Application.Name, i.Application.IsEnabled, i.Level?.ToString(), i.AccessVersion, i.Decision.IsEffective, i.Decision.Reason.ToString())).ToArray(),
                    "NotProjected", ProjectionNote));
            });

            admin.MapPut("/users/{id}/applications/{applicationId}", async (string id, string applicationId, HttpContext http, [FromKeyedServices("write")] ApplicationStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var grant = Actor(http, AdminAuditOperation.GrantApplicationAccess);
                if (grant is null) return Unidentified();
                var change = AdminAuditEntry.TryCreate(grant.ActorIssuer, grant.ActorSubject, AdminAuditOperation.ChangeApplicationAccess, http.TraceIdentifier);
                if (change is null) return Unidentified();
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty || !Guid.TryParse(applicationId, out var appId) || appId == Guid.Empty)
                    return await RefuseApp(audit, lf, grant, null, null, AdminAuditResult.ValidationRejected, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                var root = await ReadBody(http, ct);
                if (root is null) return await RefuseApp(audit, lf, grant, personId, appId, AdminAuditResult.ValidationRejected, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                string? levelText = null;
                long? version = null;
                foreach (var p in root.Value.EnumerateObject())
                {
                    switch (p.Name)
                    {
                        case "accessLevel": levelText = JsonText(p.Value); break;
                        case "expectedVersion": version = p.Value.ValueKind == JsonValueKind.Number && p.Value.TryGetInt64(out var n) ? n : -1; break;
                        default: // personId/applicationId no corpo, roles, groups…: a identidade e a aplicação vêm SOMENTE da rota
                            return await RefuseApp(audit, lf, grant, personId, appId, AdminAuditResult.ValidationRejected, "ForbiddenField", Problem(400, "forbidden-field", "Campo não permitido: a identidade e a aplicação vêm da rota."));
                    }
                }

                if (version is null or < 0) return await RefuseApp(audit, lf, grant, personId, appId, AdminAuditResult.ValidationRejected, "InvalidVersion", Problem(400, "invalid-version", "expectedVersion é obrigatório e deve ser um inteiro não negativo (0 quando ainda não há vínculo)."));
                if (levelText is not ("User" or "Admin")) return await RefuseApp(audit, lf, grant, personId, appId, AdminAuditResult.ValidationRejected, "InvalidLevel", Problem(400, "invalid-access-level", "accessLevel deve ser User ou Admin."));
                var level = Enum.Parse<AccessLevel>(levelText);
                AccessWriteResult result;
                try
                {
                    result = await store.SetAccessAsync(personId, appId, level, version.Value, grant, change, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-access-set result=StorageFailure");
                    return await RefuseApp(audit, lf, grant, personId, appId, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte as permissões antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-access-set result={Result}", result.Outcome);
                var attempt = version.Value == 0 ? grant : change;
                switch (result.Outcome)
                {
                    case ApplicationWriteOutcome.Done:
                    case ApplicationWriteOutcome.NoChanges:
                        {
                            var decision = ApplicationAccessPolicy.Decide(result.IdentityStatus, result.ApplicationEnabled, result.Level);
                            var body = new AccessChangedResponse(personId, appId, result.Level?.ToString(), result.Version, result.Outcome == ApplicationWriteOutcome.Done, result.Created, decision.IsEffective, decision.Reason.ToString(), "NotProjected",
                                result.Outcome == ApplicationWriteOutcome.NoChanges ? "Nenhuma alteração: o vínculo já tinha este nível. " + ProjectionNote : "Vínculo gravado. " + ProjectionNote);
                            if (result.Outcome == ApplicationWriteOutcome.NoChanges) await RefuseApp(audit, lf, attempt, personId, appId, AdminAuditResult.NoChanges, "NoChanges", Results.Empty);
                            return result.Created ? Results.Json(body, statusCode: 201) : Results.Json(body);
                        }
                    case ApplicationWriteOutcome.PersonNotFound:
                        return await RefuseApp(audit, lf, attempt, personId, appId, AdminAuditResult.NotFound, "PersonNotFound", Problem(404, "person-not-found", "Identidade não encontrada."));
                    case ApplicationWriteOutcome.NotFound:
                        return await RefuseApp(audit, lf, attempt, personId, appId, AdminAuditResult.NotFound, "ApplicationNotFound", Problem(404, "application-not-found", "Aplicação não encontrada."));
                    default:
                        return await RefuseApp(audit, lf, attempt, personId, appId, AdminAuditResult.VersionConflict, "VersionConflict", Problem(409, "version-conflict", "O vínculo foi alterado por outra operação (versão desatualizada). Consulte a versão atual; nada foi sobrescrito."));
                }
            });

            admin.MapDelete("/users/{id}/applications/{applicationId}", async (string id, string applicationId, HttpContext http, [FromKeyedServices("write")] ApplicationStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var entry = Actor(http, AdminAuditOperation.RevokeApplicationAccess);
                if (entry is null) return Unidentified();
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty || !Guid.TryParse(applicationId, out var appId) || appId == Guid.Empty)
                    return await RefuseApp(audit, lf, entry, null, null, AdminAuditResult.ValidationRejected, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                var versions = http.Request.Query["expectedVersion"];
                if (http.Request.Query.Keys.Any(k => k != "expectedVersion") || versions.Count != 1 || !long.TryParse(versions[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var version))
                    return await RefuseApp(audit, lf, entry, personId, appId, AdminAuditResult.ValidationRejected, "InvalidVersion", Problem(400, "invalid-version", "expectedVersion (query) é obrigatório e deve ser um inteiro não negativo (0 quando não há vínculo)."));
                AccessWriteResult result;
                try
                {
                    result = await store.RevokeAsync(personId, appId, version, entry, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-access-revoke result=StorageFailure");
                    return await RefuseApp(audit, lf, entry, personId, appId, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte as permissões antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-access-revoke result={Result}", result.Outcome);
                switch (result.Outcome)
                {
                    case ApplicationWriteOutcome.Done:
                    case ApplicationWriteOutcome.NoChanges:
                        {
                            var changed = result.Outcome == ApplicationWriteOutcome.Done;
                            var body = new AccessChangedResponse(personId, appId, null, 0, changed, false, false, nameof(AccessReason.NoBinding), "NotProjected",
                                changed ? "Vínculo revogado. " + ProjectionNote : "Nenhuma alteração: não havia vínculo. " + ProjectionNote);
                            if (!changed) await RefuseApp(audit, lf, entry, personId, appId, AdminAuditResult.NoChanges, "NoChanges", Results.Empty);
                            return Results.Json(body);
                        }
                    case ApplicationWriteOutcome.PersonNotFound:
                        return await RefuseApp(audit, lf, entry, personId, appId, AdminAuditResult.NotFound, "PersonNotFound", Problem(404, "person-not-found", "Identidade não encontrada."));
                    case ApplicationWriteOutcome.NotFound:
                        return await RefuseApp(audit, lf, entry, personId, appId, AdminAuditResult.NotFound, "ApplicationNotFound", Problem(404, "application-not-found", "Aplicação não encontrada."));
                    default:
                        return await RefuseApp(audit, lf, entry, personId, appId, AdminAuditResult.VersionConflict, "VersionConflict", Problem(409, "version-conflict", "O vínculo foi alterado por outra operação (versão desatualizada). Consulte a versão atual; nada foi revogado."));
                }
            });
        }
    }
}
