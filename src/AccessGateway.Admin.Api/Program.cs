using AccessGateway.Identity;
using Microsoft.Extensions.DependencyInjection.Extensions;
using System.Text.RegularExpressions;
using System.Net.Mime;
using AccessGateway.Admin.Api;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Protection;
using Microsoft.AspNetCore.Authentication.JwtBearer;

using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

AdminApiApp.Build(args).Run();

namespace AccessGateway.Admin.Api
{
    public static class AdminApiPolicies
    {
        public const string Admin = "AccessGateway.Admin";

        /// <summary>Consulta de autorização pelas aplicações consumidoras (T09.9.2): token de acesso com audience própria e cliente permitido.</summary>
        public const string Authorization = "AccessGateway.Authorization";

        public const string AuthorizationScheme = "authz";

        /// <summary>Perfil compartilhado do usuário autenticado (T09.10.8): token de acesso com audience de perfil e cliente listado em Profile:Clients.</summary>
        public const string Profile = "AccessGateway.Profile";

        public const string ProfileScheme = "profile";
    }

    /// <summary>Resposta de consulta: nenhum dado de CPF (nem cifra, HMAC ou chave).</summary>
    public sealed record AdminUserResponse(Guid PersonId, string FullName, string Username, string Email, string? Phone, string Status, long IdentityVersion);

    /// <summary>Página de resultados: itens com os mesmos sete campos públicos do GET por id.</summary>
    public sealed record AdminUserListResponse(IReadOnlyList<AdminUserResponse> Items, int Page, int PageSize, long TotalCount, int TotalPages);


    /// <summary>Resumo do provisionamento (derivado da outbox). Sem posse, tokens, erros internos, CPF ou dados pessoais.</summary>
    public sealed record AdminProvisioningResponse(Guid PersonId, long IdentityVersion, string OverallStatus, string? LastOperationType, string? LastOperationStatus, DateTimeOffset? LastOperationAt,
        int PendingCount, int ProcessingCount, int FailedCount, int ReconciliationRequiredCount, long? LastSucceededIdentityVersion, string Source, string Message);

    /// <summary>Evento de auditoria na consulta administrativa: somente estes campos (sem nome, e-mail, CPF, telefone, corpo, token ou exceção).</summary>
    public sealed record AdminAuditEventResponse(Guid EventId, DateTimeOffset OccurredAt, string ActorIssuer, string ActorSubject, Guid? PersonId, string Operation, string Result,
        string CorrelationId, string? ErrorCode, bool ConfirmedChange);

    public sealed record AdminAuditListResponse(IReadOnlyList<AdminAuditEventResponse> Items, int Page, int PageSize, long TotalCount, int TotalPages);

    /// <summary>Pedido de convite: e-mail e validade opcional em horas.</summary>
    public sealed record InviteRequest(string? Email, int? ValidityHours)
    {
        public override string ToString() => "InviteRequest(***)";
    }

    /// <summary>Resposta da criação: o ÚNICO lugar em que o token aparece.</summary>
    public sealed record InvitationCreatedResponse(Guid InvitationId, string Email, string Status, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, string Token, string TokenNotice)
    {
        public override string ToString() => $"InvitationCreatedResponse({InvitationId})";
    }

    /// <summary>Convite na listagem: nunca token nem hash.</summary>
    public sealed record InvitationResponse(Guid InvitationId, string Email, string Status, DateTimeOffset CreatedAt, DateTimeOffset ExpiresAt, DateTimeOffset? ConsumedAt, DateTimeOffset? RevokedAt, string InviterIssuer, string InviterSubject);

    /// <summary>Resposta da revogação: sem e-mail, token ou hash.</summary>
    public sealed record InvitationRevokedResponse(Guid InvitationId, string Status, bool Changed, DateTimeOffset? RevokedAt);

    public sealed record InvitationListResponse(IReadOnlyList<InvitationResponse> Items, int Page, int PageSize, long TotalCount, int TotalPages);

    /// <summary>Resposta da aceitação: sem CPF, HMAC, cifra, e-mail ou token.</summary>
    public sealed record InvitationAcceptedResponse(Guid PersonId, string Username, string Status, string DirectoryProvisioning, string NextStep, string Message, string PasswordSetupToken, DateTimeOffset PasswordSetupExpiresAt);

    /// <summary>Resposta da definição de senha: nunca a senha, o token ou CPF. A identidade permanece bloqueada (<c>AccessReleased=false</c>).</summary>
    public sealed record PasswordSetResponse(Guid PersonId, string Username, string State, bool AccessReleased, string Message);

    /// <summary>Acesso ao LDAP de senhas (conta gateway-pw sobre LDAPS); <c>null</c> quando não configurado.</summary>
    public sealed class PasswordDirectory(AccessGateway.Lldap.ILdapPasswordService? service)
    {
        public AccessGateway.Lldap.ILdapPasswordService? Service { get; } = service;
    }

    /// <summary>Serviço de identidade da aceitação pública: conexão própria (papel agw_invite), distinta da API administrativa.</summary>
    public sealed class AcceptIdentity(IIdentityService service)
    {
        public IIdentityService Service { get; } = service;
    }

    /// <summary>Entrada do cadastro. Todas as validações e normalizações são do domínio (nenhuma regra aqui).</summary>
    public sealed record CreateUserRequest(string? FullName, string? Username, string? Email, string? Cpf, string? Phone)
    {
        public override string ToString() => "CreateUserRequest(***)";
    }

    /// <summary>Resposta do cadastro: os sete campos públicos + o estado do provisionamento. Nunca CPF, HMAC, cifra ou chave.</summary>
    public sealed record CreatedUserResponse(Guid PersonId, string FullName, string Username, string Email, string? Phone, string Status, long IdentityVersion, string DirectoryProvisioning, string Message, bool IdempotentReplay);

    /// <summary>Resposta da edição: os sete campos públicos + se houve mudança e o estado da projeção. Nunca CPF, HMAC, cifra ou chave.</summary>
    public sealed record UpdatedUserResponse(Guid PersonId, string FullName, string Username, string Email, string? Phone, string Status, long IdentityVersion, bool Changed, string DirectoryProvisioning, string Message);

    /// <summary>
    /// Corpo do PUT. Campos ausentes = manter. <c>phone</c>: ausente = manter, <c>null</c> = remover, texto = definir/substituir. Qualquer outra propriedade
    /// (username, personId, status…) marca <see cref="ForbiddenField"/>: é recusada, não ignorada. As validações dos valores são do domínio.
    /// </summary>
    internal sealed class UpdateCommandBody
    {
        public string? FullName { get; private init; }

        public string? Email { get; private init; }

        public string? Cpf { get; private init; }

        public PhoneInput? Phone { get; private init; }

        public long? ExpectedVersion { get; private init; }

        public bool ForbiddenField { get; private init; }

        public static UpdateCommandBody? From(System.Text.Json.JsonElement root)
        {
            if (root.ValueKind != System.Text.Json.JsonValueKind.Object) return null;
            string? name = null, email = null, cpf = null;
            PhoneInput? phone = null;
            long? version = null;
            var forbidden = false;
            foreach (var p in root.EnumerateObject())
            {
                switch (p.Name.ToLowerInvariant())
                {
                    case "fullname": name = Str(p.Value); break;
                    case "email": email = Str(p.Value); break;
                    case "cpf": cpf = Str(p.Value); break;
                    case "phone": phone = p.Value.ValueKind == System.Text.Json.JsonValueKind.Null ? PhoneInput.Clear : PhoneInput.Set(Str(p.Value)); break;
                    case "expectedversion": version = p.Value.ValueKind == System.Text.Json.JsonValueKind.Number && p.Value.TryGetInt64(out var n) ? n : 0; break;
                    default: forbidden = true; break;
                }
            }

            return new UpdateCommandBody { FullName = name, Email = email, Cpf = cpf, Phone = phone, ExpectedVersion = version, ForbiddenField = forbidden };

            static string? Str(System.Text.Json.JsonElement e) => e.ValueKind switch
            {
                System.Text.Json.JsonValueKind.String => e.GetString(),
                System.Text.Json.JsonValueKind.Null => null,
                _ => "\u0000", // tipo errado: o domínio recusa o valor (400 de validação)
            };
        }

        public override string ToString() => "UpdateCommandBody(***)";
    }
    /// <summary>Resposta de ativação/desativação: sete campos públicos + se houve mudança e o estado da projeção. Sem CPF; não afirma acesso habilitado.</summary>
    public sealed record StatusChangedResponse(Guid PersonId, string FullName, string Username, string Email, string? Phone, string Status, long IdentityVersion, bool Changed, string DirectoryProvisioning, string Message);


    /// <summary>Carrega as chaves de CPF na partida: se estiverem ilegíveis/inválidas a API não sobe.</summary>
    internal sealed class CpfKeyStartupCheck(IServiceProvider services) : IHostedService
    {
        public Task StartAsync(CancellationToken cancellationToken)
        {
            _ = services.GetRequiredService<ICpfProtector>();
            _ = services.GetRequiredService<IdempotencyKeyring>();
            return Task.CompletedTask;
        }

        public Task StopAsync(CancellationToken cancellationToken) => Task.CompletedTask;
    }

    /// <summary>Marcador do assembly (ponto de apoio para testes em processo).</summary>
    public sealed class AdminApiMarker;

    public static partial class AdminApiApp
    {
        public static WebApplication Build(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);
            // O log de requisições do ASP.NET contém o caminho (id/username): fora do nível de informação. Os logs próprios abaixo não levam dados pessoais.
            builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

            builder.Services.AddSingleton<IValidateOptions<AdminApiOptions>, AdminApiOptionsValidator>();
            builder.Services.TryAddSingleton(TimeProvider.System);
            builder.Services.AddSingleton(sp => { var r = sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.RateLimiting; return new AdminRateLimiter(sp.GetRequiredService<TimeProvider>(), r.ReadPermitLimit, r.WritePermitLimit, TimeSpan.FromSeconds(r.WindowSeconds), r.MaxPartitions, r.AcceptPermitLimit, r.AcceptGlobalPermitLimit); });
            // Falha fechada: a validação roda na partida do host (ValidateOnStart); sem configuração válida o processo não escuta (nada de modo anônimo).
            builder.Services.AddOptions<AdminApiOptions>().Bind(builder.Configuration.GetSection(AdminApiOptions.Section)).ValidateOnStart();

            // Dois caminhos INDEPENDENTES: leitura (GET) → agw_api_ro, sem CPF; escrita (POST) → agw_api + chaves de CPF.
            builder.Services.AddKeyedSingleton("read", (sp, _) => CreateDataSource(sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.Database, "agw-admin-api"));
            builder.Services.AddKeyedSingleton("write", (sp, _) => CreateDataSource(sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.WriteDatabase, "agw-admin-api-write"));
            builder.Services.AddSingleton<IAdminIdentityReader>(sp => new AdminIdentityReader(sp.GetRequiredKeyedService<NpgsqlDataSource>("read"))); // leitura pela visão sem CPF
            builder.Services.AddSingleton<IAdminAuditReader>(sp => new AdminAuditReader(sp.GetRequiredKeyedService<NpgsqlDataSource>("read"))); // histórico: visão própria, papel agw_api_ro
            builder.Services.AddSingleton(sp => new AdminAuditWriter(sp.GetRequiredKeyedService<NpgsqlDataSource>("write"))); // auditoria: conexão de escrita (agw_api), só INSERT
            builder.Services.AddSingleton<ICpfProtector>(sp =>
            {
                var c = sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.Cpf;
                return new CpfProtector(CpfKeyring.LoadFromFiles(new CpfKeyFiles(c.EncryptionKeysDirectory, c.ActiveKeyId, c.HmacKeyFile) { RequireRestrictedFileModes = c.RequireRestrictedFileModes }));
            });
            builder.Services.AddSingleton<ICpfRecoverer>(sp => (ICpfRecoverer)sp.GetRequiredService<ICpfProtector>()); // o mesmo CpfProtector (chaves já validadas na partida); só o perfil devolve CPF
            builder.Services.AddKeyedSingleton("write", (sp, _) => new UserProfileStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write"))); // perfil (T09.10.8): SELECT/INSERT por agw_api
            builder.Services.AddSingleton<IIdentityService>(sp => new IdentityService(new IdentityStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write")), sp.GetRequiredService<ICpfProtector>()));
            builder.Services.AddSingleton(sp => { var o = sp.GetRequiredService<IOptions<AdminApiOptions>>().Value; return IdempotencyKeyring.Load(o.Idempotency.HmacKeyFile, o.Cpf.RequireRestrictedFileModes, o.Cpf.HmacKeyFile); }); // chave própria da idempotência
            builder.Services.AddKeyedSingleton("authz", (sp, _) => CreateDataSource(sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.ResourceAuthorization.Database, "agw-admin-api-authz")); // consulta de autorização (agw_authz, só a visão)
            builder.Services.AddSingleton(sp => new AuthorizationReader(sp.GetRequiredKeyedService<NpgsqlDataSource>("authz")));
            builder.Services.AddKeyedSingleton("read", (sp, _) => new OidcLinkStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("read")));
            builder.Services.AddKeyedSingleton("write", (sp, _) => new OidcLinkStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write")));
            builder.Services.AddKeyedSingleton("accept", (sp, _) => CreateDataSource(sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.AcceptDatabase, "agw-admin-api-accept")); // aceitação pública (agw_invite)
            builder.Services.AddSingleton(sp => new InvitationAcceptanceReader(sp.GetRequiredKeyedService<NpgsqlDataSource>("accept")));
            builder.Services.AddSingleton(sp => new AcceptIdentity(new IdentityService(new IdentityStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("accept")), sp.GetRequiredService<ICpfProtector>())));
            builder.Services.AddKeyedSingleton("read", (sp, _) => new ApplicationStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("read"))); // catálogo e vínculos: leitura (agw_api_ro)
            builder.Services.AddKeyedSingleton("write", (sp, _) => new ApplicationStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write"))); // catálogo e vínculos: escrita (agw_api)
            builder.Services.AddSingleton(sp => new PasswordSetupStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("accept")));
            builder.Services.AddSingleton(sp =>
            {
                var c = sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.PasswordSetup;
                return new PasswordDirectory(!c.Configured ? null : new AccessGateway.Lldap.LdapPasswordClient(new AccessGateway.Lldap.LdapPasswordOptions
                {
                    Host = c.Host, Port = c.Port, BaseDn = c.BaseDn, UserName = c.UserName, Password = new AccessGateway.Lldap.FileSecretSource(c.PasswordFile),
                    UseTls = c.UseTls, AllowInsecureTransport = c.AllowInsecureTransport, Timeout = TimeSpan.FromSeconds(c.TimeoutSeconds),
                }));
            });
            builder.Services.AddSingleton(sp => new InvitationStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write"))); // convites: gravação (agw_api)
            builder.Services.AddSingleton<IInvitationReader>(sp => new InvitationReader(sp.GetRequiredKeyedService<NpgsqlDataSource>("read"))); // convites: leitura pela visão sem hash (agw_api_ro)
            builder.Services.AddSingleton(sp => new AdminIdempotencyStore(sp.GetRequiredKeyedService<NpgsqlDataSource>("write")));
            builder.Services.AddHostedService<CpfKeyStartupCheck>(); // chaves ilegíveis/inválidas (CPF e idempotência) impedem a partida (falha fechada)

            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer().AddJwtBearer(AdminApiPolicies.AuthorizationScheme, _ => { }).AddJwtBearer(AdminApiPolicies.ProfileScheme, _ => { });
            builder.Services.AddOptions<JwtBearerOptions>(JwtBearerDefaults.AuthenticationScheme).Configure<IOptions<AdminApiOptions>>((j, o) =>
            {
                var auth = o.Value.Authentication;
                j.MapInboundClaims = false;
                j.RequireHttpsMetadata = auth.RequireHttpsMetadata;
                j.MetadataAddress = auth.MetadataAddress ?? auth.Issuer.TrimEnd('/') + "/.well-known/openid-configuration";
                j.SaveToken = false;
                j.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true, ValidIssuer = auth.Issuer,
                    ValidateAudience = true, ValidAudience = auth.Audience,
                    ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true, ValidateIssuerSigningKey = true,
                    ClockSkew = TimeSpan.FromSeconds(auth.ClockSkewSeconds),
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256], // sem "none" nem HMAC
                    ValidTypes = ["at+jwt"], // só token de ACESSO (o id_token do portal não serve)
                };
                j.Events = new JwtBearerEvents
                {
                    OnAuthenticationFailed = ctx =>
                    {
                        ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AdminApi.Auth")
                            .LogWarning("token-rejected reason={Reason}", ctx.Exception.GetType().Name); // nunca o token nem a mensagem
                        return Task.CompletedTask;
                    },
                    OnChallenge = ctx =>
                    {
                        ctx.HandleResponse();
                        return WriteProblem(ctx.HttpContext, StatusCodes.Status401Unauthorized, "unauthorized", "Autenticação necessária.", bearer: true);
                    },
                    OnForbidden = ctx => WriteProblem(ctx.HttpContext, StatusCodes.Status403Forbidden, "forbidden", "Sem autorização administrativa."),
                };
            });

            // T09.9.2 — segundo esquema: MESMO emissor/assinatura (Authelia), audience PRÓPRIA; só access token (typ at+jwt); falhas devolvem 401 sem detalhes
            builder.Services.AddOptions<JwtBearerOptions>(AdminApiPolicies.AuthorizationScheme).Configure<IOptions<AdminApiOptions>>((j, o) =>
            {
                var auth = o.Value.Authentication;
                j.MapInboundClaims = false;
                j.RequireHttpsMetadata = auth.RequireHttpsMetadata;
                j.MetadataAddress = auth.MetadataAddress ?? auth.Issuer.TrimEnd('/') + "/.well-known/openid-configuration";
                j.SaveToken = false;
                j.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true, ValidIssuer = auth.Issuer,
                    ValidateAudience = true, ValidAudience = o.Value.ResourceAuthorization.Audience,
                    ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true, ValidateIssuerSigningKey = true,
                    ClockSkew = TimeSpan.FromSeconds(auth.ClockSkewSeconds),
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ValidTypes = ["at+jwt"], // o id_token não serve como token de acesso
                };
                j.Events = new JwtBearerEvents
                {
                    OnAuthenticationFailed = ctx =>
                    {
                        ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AdminApi.Auth").LogWarning("authz-token-rejected reason={Reason}", ctx.Exception.GetType().Name);
                        return Task.CompletedTask;
                    },
                    OnChallenge = ctx =>
                    {
                        ctx.HandleResponse();
                        return WriteProblem(ctx.HttpContext, StatusCodes.Status401Unauthorized, "unauthorized", "Autenticação necessária.", bearer: true);
                    },
                    OnForbidden = ctx => WriteProblem(ctx.HttpContext, StatusCodes.Status403Forbidden, "forbidden", "Cliente sem autorização para consultar."),
                };
            });

            // T09.10.8 — terceiro esquema: MESMO emissor/assinatura (Authelia), audience PRÓPRIA de perfil. Token emitido para outra audiência (administrativa, autorização, outro recurso) é recusado: 401.
            builder.Services.AddOptions<JwtBearerOptions>(AdminApiPolicies.ProfileScheme).Configure<IOptions<AdminApiOptions>>((j, o) =>
            {
                var auth = o.Value.Authentication;
                j.MapInboundClaims = false;
                j.RequireHttpsMetadata = auth.RequireHttpsMetadata;
                j.MetadataAddress = auth.MetadataAddress ?? auth.Issuer.TrimEnd('/') + "/.well-known/openid-configuration";
                j.SaveToken = false;
                j.TokenValidationParameters = new TokenValidationParameters
                {
                    ValidateIssuer = true, ValidIssuer = auth.Issuer,
                    ValidateAudience = true, ValidAudience = o.Value.Profile.Audience,
                    ValidateLifetime = true, RequireExpirationTime = true, RequireSignedTokens = true, ValidateIssuerSigningKey = true,
                    ClockSkew = TimeSpan.FromSeconds(auth.ClockSkewSeconds),
                    ValidAlgorithms = [SecurityAlgorithms.RsaSha256],
                    ValidTypes = ["at+jwt"], // o id_token não serve como token de acesso
                };
                j.Events = new JwtBearerEvents
                {
                    OnAuthenticationFailed = ctx =>
                    {
                        ctx.HttpContext.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AdminApi.Auth").LogWarning("profile-token-rejected reason={Reason}", ctx.Exception.GetType().Name);
                        return Task.CompletedTask;
                    },
                    OnChallenge = ctx =>
                    {
                        ctx.HandleResponse();
                        return WriteProblem(ctx.HttpContext, StatusCodes.Status401Unauthorized, "unauthorized", "Autenticação necessária.", bearer: true);
                    },
                    OnForbidden = ctx => WriteProblem(ctx.HttpContext, StatusCodes.Status403Forbidden, "forbidden", "Cliente sem autorização para o perfil."),
                };
            });

            builder.Services.AddAuthorization();
            builder.Services.AddOptions<Microsoft.AspNetCore.Authorization.AuthorizationOptions>().Configure<IOptions<AdminApiOptions>>((a, o) =>
            {
                var authz = o.Value.Authorization;
                var allowedClients = o.Value.ResourceAuthorization.AllowedClientIds.ToHashSet(StringComparer.Ordinal);
                a.AddPolicy(AdminApiPolicies.Authorization, p => p
                    .AddAuthenticationSchemes(AdminApiPolicies.AuthorizationScheme)
                    .RequireAuthenticatedUser()
                    .RequireAssertion(c =>
                        !string.IsNullOrEmpty(c.User.FindFirst("iss")?.Value) && !string.IsNullOrEmpty(c.User.FindFirst("sub")?.Value) // usuário do contexto do próprio token
                        && (c.User.FindFirst("client_id")?.Value is { } cid ? allowedClients.Contains(cid) : c.User.FindFirst("azp")?.Value is { } azp && allowedClients.Contains(azp)))); // cliente consumidor permitido
                var profile = o.Value.Profile;
                a.AddPolicy(AdminApiPolicies.Profile, p => p
                    .AddAuthenticationSchemes(AdminApiPolicies.ProfileScheme)
                    .RequireAuthenticatedUser()
                    .RequireAssertion(c =>
                        profile.Enabled && !string.IsNullOrEmpty(c.User.FindFirst("iss")?.Value) && !string.IsNullOrEmpty(c.User.FindFirst("sub")?.Value) // sem clientes configurados o recurso está desligado
                        && ProfileClient(c.User, o.Value) is not null)); // cliente listado (os atributos concedidos a ele decidem o que cada rota devolve)
                a.AddPolicy(AdminApiPolicies.Admin, p => p
                    .AddAuthenticationSchemes(JwtBearerDefaults.AuthenticationScheme)
                    .RequireAuthenticatedUser()
                    .RequireAssertion(c => c.User.FindAll(authz.GroupsClaim).Any(g => string.Equals(g.Value, authz.AdminGroup, StringComparison.Ordinal))));
            });
            // sem FallbackPolicy permissiva: toda rota administrativa declara a política; o que não declara não existe

            builder.Services.AddProblemDetails();

            var app = builder.Build();
            app.UseExceptionHandler(h => h.Run(ctx =>
            {
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AdminApi")
                    .LogError("unhandled exception={ExceptionType}", ctx.Features.Get<Microsoft.AspNetCore.Diagnostics.IExceptionHandlerFeature>()?.Error.GetType().Name ?? "-");
                return WriteProblem(ctx, StatusCodes.Status500InternalServerError, "internal-error", "Erro interno.");
            }));
            app.UseStatusCodePages(ctx => ctx.HttpContext.Response.StatusCode is 404 or 405 && !ctx.HttpContext.Response.HasStarted
                ? WriteProblem(ctx.HttpContext, ctx.HttpContext.Response.StatusCode, ctx.HttpContext.Response.StatusCode == 404 ? "not-found" : "method-not-allowed", "Recurso inexistente.")
                : Task.CompletedTask);
            app.UseAuthentication();
            app.UseAuthorization();
            // T09.7.2 — endpoint PÚBLICO de aceitação: sem JWT, limitado por origem (IP da conexão) e no total. Nunca o token, o CPF, o e-mail ou o corpo entram na partição.
            app.Use(async (ctx, next) =>
            {
                if (ctx.GetEndpoint()?.Metadata.GetMetadata<PublicRateLimitedMarker>() is null) { await next(); return; }
                var limiter = ctx.RequestServices.GetRequiredService<AdminRateLimiter>();
                var origin = ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown";
                var policy = AdminRatePolicy.PublicAccept;
                var decision = limiter.TryAcquire(policy, "origin", origin);
                if (decision.Allowed)
                {
                    policy = AdminRatePolicy.PublicAcceptGlobal;
                    decision = limiter.TryAcquire(policy, "all", "all");
                }

                if (decision.Allowed) { await next(); return; }
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AdminApi.RateLimit")
                    .LogWarning("rate-limited policy={Policy} partition={Partition} reason={Reason}", policy, decision.PartitionTag, decision.CapacityExceeded ? "capacity" : "limit");
                ctx.Response.Headers.RetryAfter = decision.RetryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
                ctx.Response.Headers.CacheControl = "no-store";
                await WriteProblem(ctx, StatusCodes.Status429TooManyRequests, "rate-limit-exceeded", "Limite de requisições excedido. Tente novamente mais tarde.");
            });

            // T09.6.10 — limite de frequência DEPOIS de autenticação e autorização: só requisições já autenticadas como gateway-admin chegam aqui (401/403 não consomem cota).
            // A partição usa exclusivamente iss+sub do JWT validado. Bloqueada, a requisição NÃO chega ao endpoint (nenhum serviço, PostgreSQL, auditoria ou LDAP).
            app.Use(async (ctx, next) =>
            {
                if (ctx.GetEndpoint()?.Metadata.GetMetadata<AdminRateLimitedMarker>() is null) { await next(); return; }
                var iss = ctx.User.FindFirst("iss")?.Value;
                var sub = ctx.User.FindFirst("sub")?.Value;
                if (string.IsNullOrEmpty(iss) || string.IsNullOrEmpty(sub)) { await WriteProblem(ctx, StatusCodes.Status403Forbidden, "actor-unidentified", "Não foi possível identificar o administrador autenticado."); return; }
                var policy = HttpMethods.IsGet(ctx.Request.Method) || HttpMethods.IsHead(ctx.Request.Method) || HttpMethods.IsOptions(ctx.Request.Method) ? AdminRatePolicy.AdminRead : AdminRatePolicy.AdminWrite;
                var decision = ctx.RequestServices.GetRequiredService<AdminRateLimiter>().TryAcquire(policy, iss, sub);
                if (decision.Allowed) { await next(); return; }
                ctx.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("AdminApi.RateLimit")
                    .LogWarning("rate-limited policy={Policy} partition={Partition} reason={Reason}", policy, decision.PartitionTag, decision.CapacityExceeded ? "capacity" : "limit"); // prefixo do hash, nunca iss/sub
                ctx.Response.Headers.RetryAfter = decision.RetryAfterSeconds.ToString(System.Globalization.CultureInfo.InvariantCulture);
                await WriteProblem(ctx, StatusCodes.Status429TooManyRequests, "rate-limit-exceeded", "Limite de requisições excedido. Tente novamente mais tarde.");
            });

            app.MapGet("/health", () => Results.Json(new { status = "ok" })).AllowAnonymous();
            app.MapGet("/health/ready", async ([FromKeyedServices("read")] NpgsqlDataSource ds, CancellationToken ct) =>
            {
                try
                {
                    await using var cmd = ds.CreateCommand("SELECT 1");
                    await cmd.ExecuteScalarAsync(ct);
                    return Results.Json(new { status = "ok" });
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Results.Json(new { status = "unavailable" }, statusCode: StatusCodes.Status503ServiceUnavailable);
                }
            }).AllowAnonymous();

            var users = app.MapGroup("/api/admin/users").RequireAuthorization(AdminApiPolicies.Admin).WithMetadata(new AdminRateLimitedMarker());
            users.MapGet("/{id}", async (string id, IAdminIdentityReader svc, ILoggerFactory lf, HttpContext http, CancellationToken ct) =>
            {
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return Problem(400, "invalid-id", "Identificador inválido.");
                return Respond(lf, "by-id", await svc.GetByIdAsync(personId, ct));
            });
            users.MapGet("/by-username/{username}", async (string username, IAdminIdentityReader svc, ILoggerFactory lf, CancellationToken ct)
                => Respond(lf, "by-username", await svc.GetByUsernameAsync(username, ct)));
            users.MapPost("", async (HttpContext http, IIdentityService svc, AdminAuditWriter audit, AdminIdempotencyStore idempotencyStore, IdempotencyKeyring keyring, ILoggerFactory lf, CancellationToken ct) =>
            {
                var entry = Actor(http, AdminAuditOperation.CreateUser);
                if (entry is null) return Unidentified();

                // T09.6.11 — Idempotency-Key obrigatório (UUID), único valor; vinculado ao endpoint e ao ator (iss+sub). Nunca registrado em claro.
                var keyHeader = http.Request.Headers["Idempotency-Key"];
                if (keyHeader.Count != 1 || keyHeader[0] is not { Length: 36 } keyText || !Guid.TryParseExact(keyText, "D", out var idemKey) || idemKey == Guid.Empty)
                    return await Rejected(audit, lf, entry, null, "InvalidIdempotencyKey", Problem(400, "invalid-idempotency-key", "Cabeçalho Idempotency-Key ausente ou inválido (UUID obrigatório, um único valor)."));

                CreateUserRequest? body;
                try
                {
                    http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 8 * 1024;
                    body = await http.Request.ReadFromJsonAsync<CreateUserRequest>(ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    body = null; // JSON ilegível, tipo de conteúdo errado ou corpo grande demais
                }

                if (body is null) return await Rejected(audit, lf, entry, null, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));

                async Task<IResult> Attempted(AdminAuditResult kind, string code, Guid? person, IResult response)
                {
                    if (!await audit.RecordAttemptAsync(entry, kind, person, code, CancellationToken.None)) lf.CreateLogger("AdminApi").LogWarning("audit-write-failed result={Result}", kind);
                    return response;
                }

                IResult KeyConflict() => Problem(409, "idempotency-key-conflict", "A Idempotency-Key já foi usada com outro conteúdo. Nada foi executado.");

                async Task<IResult> Replay(Guid personId)
                {
                    var existing = await svc.GetAsync(personId, ct);
                    if (!existing.Succeeded) return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                    var v = existing.Value;
                    http.Response.Headers["Idempotent-Replayed"] = "true";
                    lf.CreateLogger("AdminApi").LogInformation("admin-create result=IdempotentReplay");
                    return await Attempted(AdminAuditResult.NoChanges, "IdempotentReplay", personId, Results.Created($"/api/admin/users/{v.PersonId}", new CreatedUserResponse(v.PersonId, v.FullName, v.Username, v.Email, v.Phone,
                        v.Status.ToString(), v.Version, "Unknown",
                        "Resposta reaproveitada de um cadastro já confirmado com esta Idempotency-Key. Nada foi criado agora; os campos refletem o estado ATUAL da identidade (consulte …/provisioning para a sincronização).", true)));
                }

                // reenvio já confirmado? (leitura; a decisão definitiva continua sendo do banco, ao reivindicar a chave na transação da criação)
                var idem = keyring.TryBuild(entry.ActorIssuer, entry.ActorSubject, idemKey, body);
                if (idem is not null)
                {
                    IdempotencyLookup found;
                    try
                    {
                        found = await idempotencyStore.LookupAsync(idem, ct);
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        return await Attempted(AdminAuditResult.Failed, "StorageFailure", null, Problem(503, "unavailable", "Serviço temporariamente indisponível. Nada foi gravado."));
                    }

                    if (found.Status == IdempotencyStatus.DifferentRequest) return await Attempted(AdminAuditResult.Conflict, "IdempotencyKeyConflict", null, KeyConflict());
                    if (found.Status == IdempotencyStatus.SameRequest) return await Replay(found.PersonId!.Value);
                }

                var result = await svc.CreateAsync(new CreateIdentityCommand(body.FullName, body.Username, body.Email, body.Cpf, body.Phone), ct, entry, idem);
                lf.CreateLogger("AdminApi").LogInformation("admin-create result={Result} outcome={Outcome}", result.Succeeded ? "Created" : result.Error, result.Outcome); // sem dado pessoal nem identificador
                if (result.Error == ApplicationError.IdempotencyKeyConflict) return await Attempted(AdminAuditResult.Conflict, "IdempotencyKeyConflict", null, KeyConflict());
                if (result.Error == ApplicationError.IdempotentReplay)
                {
                    // corrida: outra requisição com a mesma chave confirmou primeiro. Nada foi gravado aqui; devolve o resultado dela.
                    try
                    {
                        var again = idem is null ? default : await idempotencyStore.LookupAsync(idem, ct);
                        if (again.Status == IdempotencyStatus.SameRequest) return await Replay(again.PersonId!.Value);
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                    }

                    return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                }

                await RecordOutcomeAsync(audit, lf, entry, null, result, null);
                if (result.Succeeded)
                {
                    var v = result.Value;
                    return Results.Created($"/api/admin/users/{v.PersonId}", new CreatedUserResponse(v.PersonId, v.FullName, v.Username, v.Email, v.Phone, v.Status.ToString(), v.Version,
                        "Pending", "Identidade cadastrada. O provisionamento no diretório está pendente: o usuário ainda não está ativo nem apto a autenticar.", false));
                }

                return result.Error switch
                {
                    ApplicationError.Validation => Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Dados inválidos.", Type = "urn:accessgateway:problem:validation",
                        Extensions = { ["errors"] = result.ValidationErrors.Select(x => new { field = x.Field.ToString(), code = x.Code.ToString() }).ToArray() }, // campo + código, nunca o valor
                    }, statusCode: 400, contentType: "application/problem+json"),
                    ApplicationError.Conflict => Results.Json(new ProblemDetails
                    {
                        Status = 409, Title = "Username, e-mail ou CPF já cadastrado.", Type = "urn:accessgateway:problem:conflict",
                        Extensions = { ["fields"] = result.ConflictFields.Select(x => x.ToString()).ToArray() },
                    }, statusCode: 409, contentType: "application/problem+json"),
                    ApplicationError.CryptoFailure => Problem(503, "crypto-unavailable", "Proteção de dados indisponível. Nada foi gravado."),
                    ApplicationError.StorageFailure when result.Outcome == StorageOutcome.NotApplied => Problem(503, "unavailable", "Serviço temporariamente indisponível. Nada foi gravado."),
                    ApplicationError.StorageFailure => Results.Json(new ProblemDetails
                    {
                        Status = 503, Title = "Resultado do cadastro desconhecido.", Type = "urn:accessgateway:problem:outcome-unknown",
                        Detail = "O cadastro pode ou não ter sido gravado. Repita a requisição com a MESMA Idempotency-Key e o mesmo conteúdo: se foi confirmado, a resposta anterior é reaproveitada; se não, o cadastro é feito uma única vez.",
                        Extensions = { ["outcome"] = "unknown" },
                    }, statusCode: 503, contentType: "application/problem+json"),
                    _ => Problem(503, "unavailable", "Serviço temporariamente indisponível."),
                };
            });
            users.MapPut("/{id}", async (string id, HttpContext http, IIdentityService svc, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                var entry = Actor(http, AdminAuditOperation.UpdateUser);
                if (entry is null) return Unidentified();
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return await Rejected(audit, lf, entry, null, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                UpdateCommandBody? parsed;
                try
                {
                    http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 8 * 1024;
                    using var doc = await System.Text.Json.JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
                    parsed = UpdateCommandBody.From(doc.RootElement);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    parsed = null; // JSON ilegível, corpo grande demais
                }

                if (parsed is null) return await Rejected(audit, lf, entry, personId, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                if (parsed.ForbiddenField) return await Rejected(audit, lf, entry, personId, "ForbiddenField", Problem(400, "forbidden-field", "Campo não editável por este endpoint (username, personId e status são imutáveis aqui)."));
                if (parsed.ExpectedVersion is null or < 1) return await Rejected(audit, lf, entry, personId, "InvalidVersion", Problem(400, "invalid-version", "expectedVersion é obrigatório e deve ser um inteiro positivo."));

                var result = await svc.UpdateProfileAsync(new UpdateProfileCommand(personId, parsed.ExpectedVersion.Value, parsed.FullName, parsed.Email, parsed.Phone, parsed.Cpf), ct, entry);
                lf.CreateLogger("AdminApi").LogInformation("admin-update result={Result} outcome={Outcome}", result.Succeeded ? "Updated" : result.Error, result.Outcome); // sem dado pessoal nem identificador
                await RecordOutcomeAsync(audit, lf, entry, personId, result, parsed.ExpectedVersion);
                if (result.Succeeded)
                {
                    var v = result.Value;
                    var changed = v.Version != parsed.ExpectedVersion;
                    return Results.Json(new UpdatedUserResponse(v.PersonId, v.FullName, v.Username, v.Email, v.Phone, v.Status.ToString(), v.Version, changed,
                        changed ? "Pending" : "NotRequired",
                        changed ? "Dados atualizados. Alterações que exigem projeção no LLDAP ainda dependem do processamento da outbox."
                                : "Nenhuma alteração: os valores já estavam gravados. Nada foi enfileirado."));
                }

                return result.Error switch
                {
                    ApplicationError.Validation => Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Dados inválidos.", Type = "urn:accessgateway:problem:validation",
                        Extensions = { ["errors"] = result.ValidationErrors.Select(x => new { field = x.Field.ToString(), code = x.Code.ToString() }).ToArray() },
                    }, statusCode: 400, contentType: "application/problem+json"),
                    ApplicationError.NoChanges => Problem(400, "no-fields", "Informe ao menos um campo a alterar (fullName, email, phone ou cpf)."),
                    ApplicationError.NotFound => Problem(404, "not-found", "Identidade não encontrada."),
                    ApplicationError.Conflict => Results.Json(new ProblemDetails
                    {
                        Status = 409, Title = "E-mail ou CPF já cadastrado em outra identidade.", Type = "urn:accessgateway:problem:conflict",
                        Extensions = { ["fields"] = result.ConflictFields.Select(x => x.ToString()).ToArray() },
                    }, statusCode: 409, contentType: "application/problem+json"),
                    ApplicationError.VersionConflict => Problem(409, "version-conflict", "A identidade foi alterada por outra operação (versão desatualizada). Consulte a versão atual e reaplique a edição; nada foi sobrescrito."),
                    ApplicationError.CryptoFailure => Problem(503, "crypto-unavailable", "Proteção de dados indisponível. Nada foi gravado."),
                    ApplicationError.StorageFailure when result.Outcome == StorageOutcome.NotApplied => Problem(503, "unavailable", "Serviço temporariamente indisponível. Nada foi alterado."),
                    ApplicationError.StorageFailure => Results.Json(new ProblemDetails
                    {
                        Status = 503, Title = "Resultado da edição desconhecido.", Type = "urn:accessgateway:problem:outcome-unknown",
                        Detail = "A edição pode ou não ter sido gravada. Não repita às cegas: consulte GET /api/admin/users/{id} e compare identityVersion com a versão esperada.",
                        Extensions = { ["outcome"] = "unknown" },
                    }, statusCode: 503, contentType: "application/problem+json"),
                    _ => Problem(503, "unavailable", "Serviço temporariamente indisponível."),
                };
            });
            users.MapPost("/{id}/activate", (string id, HttpContext http, IIdentityService svc, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct)
                => ChangeStatusAsync("activate", AdminAuditOperation.ActivateUser, id, http, audit, (pid, v, e, c) => svc.ActivateAsync(pid, v, c, e), lf, ct));
            users.MapPost("/{id}/disable", (string id, HttpContext http, IIdentityService svc, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct)
                => ChangeStatusAsync("disable", AdminAuditOperation.DisableUser, id, http, audit, (pid, v, e, c) => svc.DisableAsync(pid, v, c, e), lf, ct));
            users.MapGet("", async (HttpContext http, IAdminIdentityReader svc, ILoggerFactory lf, CancellationToken ct) =>
            {
                var invalid = new List<string>(); // só NOMES de parâmetros, nunca os valores
                string? One(string name)
                {
                    var v = http.Request.Query[name];
                    if (v.Count > 1) { invalid.Add(name); return null; }
                    return v.Count == 0 ? null : v[0];
                }

                int Int(string name, int def, int min, int max)
                {
                    var s = One(name);
                    if (s is null) return def;
                    if (!int.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) || n < min || n > max) { invalid.Add(name); return def; }
                    return n;
                }

                var search = One("search");
                if (search is not null && (search.Length > AdminListQuery.MaxSearchLength || search.Any(char.IsControl))) { invalid.Add("search"); search = null; }
                AccessGateway.Identity.IdentityStatus? status = null;
                var statusText = One("status");
                if (statusText is not null)
                {
                    if (statusText is "Pending" or "Active" or "Disabled") status = Enum.Parse<AccessGateway.Identity.IdentityStatus>(statusText); // só os três nomes, sem números nem variações
                    else invalid.Add("status");
                }

                var page = Int("page", 1, 1, AdminListQuery.MaxPage);
                var pageSize = Int("pageSize", 20, 1, AdminListQuery.MaxPageSize);
                var sortBy = AdminSortField.Username;
                var sortText = One("sortBy");
                if (sortText is not null)
                {
                    switch (sortText.ToLowerInvariant())
                    {
                        case "username": sortBy = AdminSortField.Username; break;
                        case "fullname": sortBy = AdminSortField.FullName; break;
                        case "email": sortBy = AdminSortField.Email; break;
                        default: invalid.Add("sortBy"); break;
                    }
                }

                var descending = false;
                var dirText = One("sortDirection");
                if (dirText is not null)
                {
                    switch (dirText.ToLowerInvariant())
                    {
                        case "asc": break;
                        case "desc": descending = true; break;
                        default: invalid.Add("sortDirection"); break;
                    }
                }

                if (invalid.Count > 0)
                    return Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Parâmetros de consulta inválidos.", Type = "urn:accessgateway:problem:invalid-query",
                        Extensions = { ["parameters"] = invalid.Distinct().Order(StringComparer.Ordinal).ToArray() },
                    }, statusCode: 400, contentType: "application/problem+json");

                var result = await svc.ListAsync(new AdminListQuery(search, status, page, pageSize, sortBy, descending), ct);
                lf.CreateLogger("AdminApi").LogInformation("admin-list result={Result} count={Count}", result.Outcome, result.Items.Count); // sem o termo pesquisado nem identificadores
                if (result.Outcome != AdminReadOutcome.Found) return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                var totalPages = (int)((result.TotalCount + pageSize - 1) / pageSize);
                return Results.Json(new AdminUserListResponse(
                    result.Items.Select(v => new AdminUserResponse(v.PersonId, v.FullName, v.Username, v.Email, v.Phone, v.Status.ToString(), v.Version)).ToArray(),
                    page, pageSize, result.TotalCount, totalPages));
            });
            users.MapGet("/{id}/provisioning", async (string id, IAdminIdentityReader svc, ILoggerFactory lf, CancellationToken ct) =>
            {
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return Problem(400, "invalid-id", "Identificador inválido.");
                var result = await svc.GetProvisioningAsync(personId, ct);
                lf.CreateLogger("AdminApi").LogInformation("admin-provisioning result={Result} status={Status}", result.Outcome, result.Summary?.OverallStatus.ToString() ?? "-"); // sem identificador nem dado pessoal
                if (result.Outcome == AdminReadOutcome.NotFound) return Problem(404, "not-found", "Identidade não encontrada.");
                if (result.Outcome != AdminReadOutcome.Found) return Problem(503, "unavailable", "Serviço temporariamente indisponível."); // nunca vira NotProvisioned
                var s = result.Summary!;
                return Results.Json(new AdminProvisioningResponse(s.PersonId, s.IdentityVersion, s.OverallStatus.ToString(), s.LastOperationType, s.LastOperationStatus, s.LastOperationAt,
                    s.PendingCount, s.ProcessingCount, s.FailedCount, s.ReconciliationRequiredCount, s.LastSucceededIdentityVersion, "outbox",
                    "Estado derivado apenas da fila de provisionamento (outbox) no PostgreSQL. Não consulta o LLDAP nem o Authelia e não indica se o acesso está efetivamente liberado ou bloqueado."));
            });
            app.MapGet("/api/admin/audit-events", async (HttpContext http, IAdminAuditReader reader, ILoggerFactory lf, CancellationToken ct) =>
            {
                // Eventos de auditoria são sensíveis (revelam atividade administrativa): só gateway-admin, consulta estrita e sem eco dos valores.
                var invalid = new HashSet<string>(StringComparer.Ordinal); // só NOMES de parâmetros conhecidos
                var known = new[] { "personId", "actorSubject", "actorIssuer", "operation", "result", "from", "through", "page", "pageSize" };
                foreach (var key in http.Request.Query.Keys)
                    if (!known.Contains(key, StringComparer.Ordinal)) invalid.Add("unknownParameter"); // nome desconhecido: não é devolvido

                string? One(string name)
                {
                    var v = http.Request.Query[name];
                    if (v.Count > 1) { invalid.Add(name); return null; }
                    if (v.Count == 1 && string.IsNullOrEmpty(v[0])) { invalid.Add(name); return null; }
                    return v.Count == 0 ? null : v[0];
                }

                Guid? personId = null;
                var personText = One("personId");
                if (personText is not null)
                {
                    if (Guid.TryParseExact(personText, "D", out var g) && g != Guid.Empty) personId = g;
                    else invalid.Add("personId");
                }

                string? Ident(string name)
                {
                    var s = One(name);
                    if (s is null) return null;
                    if (s.Length > AdminAuditQuery.MaxIdentifierLength || !s.All(c => c is >= '\x21' and <= '\x7E')) { invalid.Add(name); return null; }
                    return s;
                }

                var issuer = Ident("actorIssuer");
                var subject = Ident("actorSubject");
                if ((issuer is null) != (subject is null) && !invalid.Contains("actorIssuer") && !invalid.Contains("actorSubject")) { invalid.Add("actorIssuer"); invalid.Add("actorSubject"); } // sempre juntos

                AdminAuditOperation? operation = null;
                var opText = One("operation");
                if (opText is not null)
                {
                    if (Enum.TryParse<AdminAuditOperation>(opText, ignoreCase: false, out var op) && Enum.IsDefined(op) && !char.IsDigit(opText[0])) operation = op;
                    else invalid.Add("operation");
                }

                AdminAuditResult? result = null;
                var resText = One("result");
                if (resText is not null)
                {
                    if (Enum.TryParse<AdminAuditResult>(resText, ignoreCase: false, out var r) && Enum.IsDefined(r) && !char.IsDigit(resText[0])) result = r;
                    else invalid.Add("result");
                }

                DateTimeOffset? Utc(string name)
                {
                    var s = One(name);
                    if (s is null) return null;
                    // ISO 8601 estrito em UTC explícito (Z ou +00:00): nada de fuso local ou interpretação cultural
                    if (!Regex.IsMatch(s, @"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,7})?(Z|[+-]00:00)$", RegexOptions.CultureInvariant)
                        || !DateTimeOffset.TryParse(s, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) || d.Offset != TimeSpan.Zero) { invalid.Add(name); return null; }
                    return d;
                }

                var from = Utc("from");
                var through = Utc("through");
                int Int(string name, int def, int min, int max)
                {
                    var s = One(name);
                    if (s is null) return def;
                    if (!int.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) || n < min || n > max) { invalid.Add(name); return def; }
                    return n;
                }

                var page = Int("page", 1, 1, AdminAuditQuery.MaxPage);
                var pageSize = Int("pageSize", 20, 1, AdminAuditQuery.MaxPageSize);
                var query = new AdminAuditQuery(personId, issuer, subject, operation, result, from, through, page, pageSize);
                if (invalid.Count == 0 && !query.IsValid()) // datas fora do intervalo permitido, intervalo invertido ou longo demais
                {
                    if (from is not null && through is not null && from > through) { invalid.Add("from"); invalid.Add("through"); }
                    else if (from is not null && through is not null && through - from > AdminAuditQuery.MaxSpan) { invalid.Add("from"); invalid.Add("through"); }
                    else { if (from is not null) invalid.Add("from"); if (through is not null) invalid.Add("through"); }
                }

                if (invalid.Count > 0)
                    return Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Parâmetros de consulta inválidos.", Type = "urn:accessgateway:problem:invalid-query",
                        Extensions = { ["parameters"] = invalid.Order(StringComparer.Ordinal).ToArray() },
                    }, statusCode: 400, contentType: "application/problem+json");

                var listed = await reader.ListAsync(query, ct);
                lf.CreateLogger("AdminApi").LogInformation("admin-audit-query result={Result} count={Count}", listed.Outcome, listed.Items.Count); // nunca os valores dos filtros nem os eventos
                if (listed.Outcome != AdminReadOutcome.Found) return Problem(503, "unavailable", "Serviço temporariamente indisponível."); // nunca vira "histórico vazio"
                var totalPages = (int)((listed.TotalCount + pageSize - 1) / pageSize);
                return Results.Json(new AdminAuditListResponse(
                    listed.Items.Select(e => new AdminAuditEventResponse(e.EventId, e.OccurredAt, e.ActorIssuer, e.ActorSubject, e.PersonId, e.Operation, e.Result, e.CorrelationId, e.ErrorCode, e.ConfirmedChange)).ToArray(),
                    page, pageSize, listed.TotalCount, totalPages));
            }).RequireAuthorization(AdminApiPolicies.Admin).WithMetadata(new AdminRateLimitedMarker());
            var invitations = app.MapGroup("/api/admin/invitations").RequireAuthorization(AdminApiPolicies.Admin).WithMetadata(new AdminRateLimitedMarker());
            invitations.MapPost("", async (HttpContext http, InvitationStore store, AdminAuditWriter audit, IOptions<AdminApiOptions> options, ILoggerFactory lf, CancellationToken ct) =>
            {
                // O token só existe nesta resposta: nunca em cache, banco (só o hash), log, auditoria ou consulta posterior.
                http.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
                http.Response.Headers.Pragma = "no-cache";
                var entry = Actor(http, AdminAuditOperation.CreateInvitation);
                if (entry is null) return Unidentified();
                var cfg = options.Value.Invitations;
                InviteRequest? body;
                try
                {
                    http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 2 * 1024;
                    body = await http.Request.ReadFromJsonAsync<InviteRequest>(ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    body = null;
                }

                if (body is null) return await Rejected(audit, lf, entry, null, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                var email = EmailAddress.Create(body.Email);
                if (!email.IsSuccess)
                    return await Rejected(audit, lf, entry, null, "Validation", Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Dados inválidos.", Type = "urn:accessgateway:problem:validation",
                        Extensions = { ["errors"] = email.Errors.Select(x => new { field = x.Field.ToString(), code = x.Code.ToString() }).ToArray() }, // campo + código, nunca o valor
                    }, statusCode: 400, contentType: "application/problem+json"));
                var hours = body.ValidityHours ?? cfg.DefaultValidityHours;
                if (hours < cfg.MinValidityHours || hours > cfg.MaxValidityHours)
                    return await Rejected(audit, lf, entry, null, "InvalidValidity", Problem(400, "invalid-validity", $"validityHours deve estar entre {cfg.MinValidityHours} e {cfg.MaxValidityHours}."));

                var raw = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32); // 256 bits
                var hash = System.Security.Cryptography.SHA256.HashData(raw);
                InvitationCreateResult created;
                try
                {
                    created = await store.CreateAsync(new NewInvitation(email.Value.Value, hash, hours), entry, entry.ActorIssuer, entry.ActorSubject, cfg.MaxPerEmailPerDay, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-invitation-create result=StorageFailure");
                    // se o commit tivesse ocorrido, o token nunca foi entregue: o convite é inutilizável e some da lista como pendente ao expirar
                    return await Rejected(audit, lf, entry, null, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Nenhum token foi entregue."), AdminAuditResult.Failed);
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-invitation-create result={Result}", created.Outcome); // sem e-mail nem token
                if (created.Outcome == InvitationCreateOutcome.Created)
                {
                    var token = "agwi_" + Convert.ToBase64String(raw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                    return Results.Json(new InvitationCreatedResponse(created.InvitationId!.Value, email.Value.Value, "Pending", created.CreatedAt!.Value, created.ExpiresAt!.Value, token,
                        "Este token é exibido UMA única vez e não pode ser recuperado depois (o servidor guarda apenas o hash). Trate-o como segredo temporário e entregue-o somente ao convidado."), statusCode: 201);
                }

                var (kind, code, problem) = created.Outcome switch
                {
                    InvitationCreateOutcome.IdentityExists => (AdminAuditResult.Conflict, "IdentityExists", Results.Json(new ProblemDetails { Status = 409, Title = "Já existe uma identidade com este e-mail.", Type = "urn:accessgateway:problem:conflict", Extensions = { ["fields"] = new[] { "Email" } } }, statusCode: 409, contentType: "application/problem+json")),
                    InvitationCreateOutcome.PendingExists => (AdminAuditResult.Conflict, "InvitationPending", Problem(409, "invitation-already-pending", "Já existe um convite ativo para este e-mail.")),
                    _ => (AdminAuditResult.Conflict, "InvitationLimit", Problem(409, "invitation-limit-reached", "Limite de convites para este e-mail nas últimas 24 horas atingido.")),
                };
                return await Rejected(audit, lf, entry, null, code, problem, kind);
            });
            // T09.7.5 — revogação administrativa: Pendente → Revogado; o resto não é alterado. Sem corpo. Nunca devolve token nem hash.
            invitations.MapPost("{id}/revoke", async (string id, HttpContext http, InvitationStore store, AdminAuditWriter audit, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store";
                var entry = Actor(http, AdminAuditOperation.RevokeInvitation);
                if (entry is null) return Unidentified();
                async Task<IResult> Refuse(Guid? invitation, AdminAuditResult kind, string code, IResult problem)
                {
                    if (!await audit.RecordAttemptAsync(entry, kind, null, code, CancellationToken.None, invitation))
                        lf.CreateLogger("AdminApi").LogWarning("audit-write-failed result={Result}", kind);
                    return problem;
                }

                if (!Guid.TryParse(id, out var invitationId) || invitationId == Guid.Empty) return await Refuse(null, AdminAuditResult.ValidationRejected, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
                InvitationRevokeResult result;
                try
                {
                    result = await store.RevokeAsync(invitationId, entry, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("admin-invitation-revoke result=StorageFailure");
                    return await Refuse(invitationId, AdminAuditResult.Failed, "StorageFailure", Problem(503, "unavailable", "Serviço temporariamente indisponível. Consulte o convite antes de repetir."));
                }

                lf.CreateLogger("AdminApi").LogInformation("admin-invitation-revoke result={Result}", result.Outcome); // sem e-mail, token ou hash
                switch (result.Outcome)
                {
                    case InvitationRevokeOutcome.Revoked:
                        return Results.Json(new InvitationRevokedResponse(invitationId, "Revoked", true, result.RevokedAt));
                    case InvitationRevokeOutcome.AlreadyRevoked:
                        await Refuse(invitationId, AdminAuditResult.NoChanges, "AlreadyRevoked", Results.Empty);
                        return Results.Json(new InvitationRevokedResponse(invitationId, "Revoked", false, result.RevokedAt));
                    case InvitationRevokeOutcome.Expired:
                        return await Refuse(invitationId, AdminAuditResult.Conflict, "InvitationExpired", Problem(409, "invitation-expired", "O convite já expirou e não pode ser revogado."));
                    case InvitationRevokeOutcome.Consumed:
                        return await Refuse(invitationId, AdminAuditResult.Conflict, "InvitationConsumed", Problem(409, "invitation-consumed", "O convite já foi utilizado e não pode ser revogado."));
                    default:
                        return await Refuse(invitationId, AdminAuditResult.NotFound, "NotFound", Problem(404, "not-found", "Convite não encontrado."));
                }
            });
            invitations.MapGet("", async (HttpContext http, IInvitationReader reader, ILoggerFactory lf, CancellationToken ct) =>
            {
                var invalid = new HashSet<string>(StringComparer.Ordinal);
                var known = new[] { "status", "email", "page", "pageSize" };
                foreach (var key in http.Request.Query.Keys)
                    if (!known.Contains(key, StringComparer.Ordinal)) invalid.Add("unknownParameter");

                string? One(string name)
                {
                    var v = http.Request.Query[name];
                    if (v.Count > 1 || (v.Count == 1 && string.IsNullOrEmpty(v[0]))) { invalid.Add(name); return null; }
                    return v.Count == 0 ? null : v[0];
                }

                InvitationStatus? status = null;
                var statusText = One("status");
                if (statusText is not null)
                {
                    if (statusText is "Pending" or "Expired" or "Revoked" or "Consumed") status = Enum.Parse<InvitationStatus>(statusText);
                    else invalid.Add("status");
                }

                string? emailFilter = null;
                var emailText = One("email");
                if (emailText is not null)
                {
                    var parsed = EmailAddress.Create(emailText);
                    if (parsed.IsSuccess) emailFilter = parsed.Value.Value;
                    else invalid.Add("email");
                }

                int Int(string name, int def, int max)
                {
                    var s = One(name);
                    if (s is null) return def;
                    if (!int.TryParse(s, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) || n < 1 || n > max) { invalid.Add(name); return def; }
                    return n;
                }

                var page = Int("page", 1, InvitationQuery.MaxPage);
                var pageSize = Int("pageSize", 20, InvitationQuery.MaxPageSize);
                if (invalid.Count > 0)
                    return Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Parâmetros de consulta inválidos.", Type = "urn:accessgateway:problem:invalid-query",
                        Extensions = { ["parameters"] = invalid.Order(StringComparer.Ordinal).ToArray() },
                    }, statusCode: 400, contentType: "application/problem+json");

                http.Response.Headers.CacheControl = "no-store";
                var listed = await reader.ListAsync(new InvitationQuery(status, emailFilter, page, pageSize), ct);
                lf.CreateLogger("AdminApi").LogInformation("admin-invitation-query result={Result} count={Count}", listed.Outcome, listed.Items.Count); // sem e-mail nem filtros
                if (listed.Outcome != AdminReadOutcome.Found) return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                var totalPages = (int)((listed.TotalCount + pageSize - 1) / pageSize);
                return Results.Json(new InvitationListResponse(
                    listed.Items.Select(i => new InvitationResponse(i.InvitationId, i.Email, i.Status.ToString(), i.CreatedAt, i.ExpiresAt, i.ConsumedAt, i.RevokedAt, i.InviterIssuer, i.InviterSubject)).ToArray(),
                    page, pageSize, listed.TotalCount, totalPages));
            });
            // T09.7.2 — aceitação PÚBLICA de convite (anônima): consome o convite e cria a identidade na mesma transação. E-mail só do convite.
            app.MapPost("/api/invitations/accept", async (HttpContext http, AcceptIdentity accept, InvitationAcceptanceReader reader, IOptions<AdminApiOptions> options, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
                http.Response.Headers.Pragma = "no-cache";
                IResult InvalidInvitation() => Problem(400, "invalid-invitation", "Convite inválido ou indisponível."); // uniforme: inexistente, malformado, expirado, revogado, consumido
                string? token = null, username = null, fullName = null, cpf = null, phone = null;
                try
                {
                    http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 4 * 1024;
                    using var doc = await System.Text.Json.JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
                    if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return Problem(400, "invalid-request", "Corpo da requisição inválido.");
                    foreach (var p in doc.RootElement.EnumerateObject())
                    {
                        string? Str() => p.Value.ValueKind switch { System.Text.Json.JsonValueKind.String => p.Value.GetString(), System.Text.Json.JsonValueKind.Null => null, _ => "\u0000" };
                        switch (p.Name)
                        {
                            case "token": token = Str(); break;
                            case "username": username = Str(); break;
                            case "fullName": fullName = Str(); break;
                            case "cpf": cpf = Str(); break;
                            case "phone": phone = Str(); break;
                            default: return Problem(400, "forbidden-field", "Campo não permitido neste endpoint."); // email, status, roles, groups, password… (sem eco do nome)
                        }
                    }
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Problem(400, "invalid-request", "Corpo da requisição inválido.");
                }

                // formato do token: agwi_ + 43 caracteres base64url (256 bits); qualquer outra coisa é "convite inválido", como um token inexistente
                if (token is null || token.Length != 48 || !Regex.IsMatch(token, "^agwi_[A-Za-z0-9_-]{43}$", RegexOptions.CultureInvariant)) return InvalidInvitation();
                byte[] raw;
                try
                {
                    raw = Convert.FromBase64String(token[5..].Replace('-', '+').Replace('_', '/') + "=");
                }
                catch (FormatException)
                {
                    return InvalidInvitation();
                }

                if (raw.Length != 32) return InvalidInvitation();
                var hash = System.Security.Cryptography.SHA256.HashData(raw);
                ActiveInvitation? invitation;
                try
                {
                    invitation = await reader.FindActiveAsync(hash, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    lf.CreateLogger("AdminApi").LogInformation("invitation-accept result=StorageFailure");
                    return Problem(503, "unavailable", "Serviço temporariamente indisponível. O convite não foi consumido.");
                }

                if (invitation is null)
                {
                    lf.CreateLogger("AdminApi").LogInformation("invitation-accept result=Invalid");
                    return InvalidInvitation();
                }

                // evento de SISTEMA: origem explícita (aceitação de convite), vinculada ao convite; nunca atribuído ao administrador que o emitiu
                var entry = AdminAuditEntry.TryCreate("system:invitation-acceptance", invitation.InvitationId.ToString("D"), AdminAuditOperation.AcceptInvitation, http.TraceIdentifier);
                if (entry is null) return Problem(503, "unavailable", "Serviço temporariamente indisponível. O convite não foi consumido.");
                // T09.7.3: credencial de definição da senha (256 bits, agwp_), distinta do convite; só o hash vai ao banco e o valor só volta na resposta de sucesso
                var setupRaw = System.Security.Cryptography.RandomNumberGenerator.GetBytes(32);
                var setupToken = "agwp_" + Convert.ToBase64String(setupRaw).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                var setupHours = options.Value.PasswordSetup.ValidityHours;
                var setupExpires = http.RequestServices.GetRequiredService<TimeProvider>().GetUtcNow().AddHours(setupHours);
                var result = await accept.Service.CreateAsync(new CreateIdentityCommand(fullName, username, invitation.Email, cpf, phone), ct, entry, null, new InvitationConsumption(hash, new PasswordSetupGrant(System.Security.Cryptography.SHA256.HashData(setupRaw), setupHours)));
                lf.CreateLogger("AdminApi").LogInformation("invitation-accept result={Result} outcome={Outcome}", result.Succeeded ? "Accepted" : result.Error, result.Outcome); // sem token, CPF, e-mail ou username
                if (result.Error == ApplicationError.Conflict)
                {
                    // corrida: se o convite foi consumido enquanto esta requisição validava, o e-mail "em uso" é a identidade criada pela outra requisição, não um conflito do convidado
                    try
                    {
                        if (await reader.FindActiveAsync(hash, ct) is null) return InvalidInvitation();
                    }
                    catch (Exception e) when (e is not OperationCanceledException)
                    {
                        return Problem(503, "unavailable", "Serviço temporariamente indisponível.");
                    }
                }

                if (result.Succeeded)
                {
                    var v = result.Value;
                    return Results.Json(new InvitationAcceptedResponse(v.PersonId, v.Username, v.Status.ToString(), "Pending", "SetInitialPassword",
                        "Cadastro recebido. Guarde a credencial de senha: ela aparece só agora e permite definir a senha inicial (POST /api/invitations/set-password) assim que a conta for criada no diretório. A conta continua BLOQUEADA até a ativação administrativa.",
                        setupToken, setupExpires), statusCode: 201);
                }

                return result.Error switch
                {
                    ApplicationError.Validation => Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "Dados inválidos.", Type = "urn:accessgateway:problem:validation",
                        Extensions = { ["errors"] = result.ValidationErrors.Where(x => x.Field != IdentityField.Email).Select(x => new { field = x.Field.ToString(), code = x.Code.ToString() }).ToArray() },
                    }, statusCode: 400, contentType: "application/problem+json"),
                    // só o username informa disponibilidade; CPF/e-mail em uso NÃO são revelados (um convidado não pode sondar quem já está cadastrado)
                    ApplicationError.Conflict when result.ConflictFields.All(x => x == IdentityField.Username) => Problem(409, "username-unavailable", "Este username não está disponível. Escolha outro; o convite continua válido."),
                    ApplicationError.Conflict => Problem(409, "registration-conflict", "Não foi possível concluir o cadastro com os dados informados. O convite não foi consumido; revise os dados ou procure o administrador."),
                    ApplicationError.InvitationUnavailable => InvalidInvitation(),
                    ApplicationError.CryptoFailure => Problem(503, "crypto-unavailable", "Proteção de dados indisponível. Nada foi gravado e o convite não foi consumido."),
                    ApplicationError.StorageFailure when result.Outcome == StorageOutcome.NotApplied => Problem(503, "unavailable", "Serviço temporariamente indisponível. Nada foi gravado e o convite não foi consumido."),
                    ApplicationError.StorageFailure => Results.Json(new ProblemDetails
                    {
                        Status = 503, Title = "Resultado do cadastro desconhecido.", Type = "urn:accessgateway:problem:outcome-unknown",
                        Detail = "O cadastro pode ou não ter sido concluído. Não repita às cegas: se uma nova tentativa informar convite inválido, o cadastro pode já ter sido concluído; procure o administrador para conferir.",
                        Extensions = { ["outcome"] = "unknown" },
                    }, statusCode: 503, contentType: "application/problem+json"),
                    _ => Problem(503, "unavailable", "Serviço temporariamente indisponível."),
                };
            }).AllowAnonymous().WithMetadata(new PublicRateLimitedMarker());
            // T09.7.3 — definição PÚBLICA da senha inicial (anônima): a credencial de configuração (agwp_) autoriza uma única definição direto no LLDAP (Password Modify sobre LDAPS,
            // conta gateway-pw). Não ativa a identidade, não libera acesso. Nunca registra a senha, o token ou o corpo.
            app.MapPost("/api/invitations/set-password", async (HttpContext http, PasswordSetupStore store, PasswordDirectory directory, IOptions<AdminApiOptions> options, ILoggerFactory lf, CancellationToken ct) =>
            {
                http.Response.Headers.CacheControl = "no-store, no-cache, max-age=0";
                http.Response.Headers.Pragma = "no-cache";
                var log = lf.CreateLogger("AdminApi");
                var cfg = options.Value.PasswordSetup;
                IResult InvalidSetup() => Problem(400, "invalid-password-setup", "Autorização de senha inválida ou indisponível.");
                IResult OutcomeUnknown() => Results.Json(new ProblemDetails
                {
                    Status = 503, Title = "Resultado desconhecido.", Type = "urn:accessgateway:problem:outcome-unknown",
                    Detail = "Não foi possível confirmar se a senha foi definida. Não tente novamente: procure o suporte para concluir a configuração.",
                }, statusCode: 503, contentType: "application/problem+json");
                string? token = null, password = null;
                try
                {
                    http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 4 * 1024;
                    using var doc = await System.Text.Json.JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
                    if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return Problem(400, "invalid-request", "Corpo da requisição inválido.");
                    foreach (var p in doc.RootElement.EnumerateObject())
                    {
                        string? Str() => p.Value.ValueKind switch { System.Text.Json.JsonValueKind.String => p.Value.GetString(), System.Text.Json.JsonValueKind.Null => null, _ => "\u0000" };
                        switch (p.Name)
                        {
                            case "token": token = Str(); break;
                            case "password": password = Str(); break;
                            default: return Problem(400, "forbidden-field", "Campo não permitido neste endpoint.");
                        }
                    }
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Problem(400, "invalid-request", "Corpo da requisição inválido.");
                }

                if (token is null || token.Length != 48 || !Regex.IsMatch(token, "^agwp_[A-Za-z0-9_-]{43}\\z", RegexOptions.CultureInvariant)) return InvalidSetup();
                byte[] raw;
                try
                {
                    raw = Convert.FromBase64String(token[5..].Replace('-', '+').Replace('_', '/') + "=");
                }
                catch (FormatException)
                {
                    return InvalidSetup();
                }

                if (raw.Length != 32) return InvalidSetup();

                // política da senha ANTES de reservar a autorização: senha inválida não consome nem bloqueia o token
                if (password is null || password.Length < cfg.MinPasswordLength || password.Length > cfg.MaxPasswordLength || password.Any(char.IsControl) || password != password.Trim())
                {
                    return Results.Json(new ProblemDetails
                    {
                        Status = 400, Title = "A senha não atende à política.", Type = "urn:accessgateway:problem:invalid-password",
                        Extensions = { ["minLength"] = cfg.MinPasswordLength, ["maxLength"] = cfg.MaxPasswordLength },
                    }, statusCode: 400, contentType: "application/problem+json");
                }

                if (directory.Service is not { } ldap) return Problem(503, "unavailable", "Serviço temporariamente indisponível. A autorização não foi consumida.");
                var hash = System.Security.Cryptography.SHA256.HashData(raw);
                PasswordSetupClaim claim;
                try
                {
                    claim = await store.ClaimAsync(hash, ct);
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log.LogInformation("set-password result=StorageFailure");
                    return Problem(503, "unavailable", "Serviço temporariamente indisponível. A autorização não foi consumida.");
                }

                if (claim.Kind == PasswordSetupClaimKind.Invalid) { log.LogInformation("set-password result=Invalid"); return InvalidSetup(); }
                if (claim.Kind == PasswordSetupClaimKind.ProvisioningPending)
                {
                    log.LogInformation("set-password result=ProvisioningPending");
                    http.Response.Headers.RetryAfter = "60";
                    return Problem(409, "provisioning-pending", "A conta ainda está sendo preparada no diretório. Tente novamente em alguns minutos; a autorização não foi consumida.");
                }

                // A partir daqui a reserva (Applying) existe: o desfecho DEVE ser registrado, mesmo que o cliente desista (o token de cancelamento NÃO é usado).
                var done = CancellationToken.None;
                try
                {
                    await ldap.SetPasswordAsync(claim.Username, password, done);
                }
                catch (AccessGateway.Lldap.LldapException e) when (e.WriteOutcome != AccessGateway.Lldap.WriteOutcome.Unknown)
                {
                    log.LogWarning("set-password result=NotApplied kind={Kind}", e.Kind);
                    try { await store.ReleaseAsync(claim.SetupId, "Ldap" + e.Kind, done); }
                    catch (Exception) { log.LogError("set-password release-failed"); } // fica Applying e vence para reconciliação; nunca repete sozinho
                    return e.Kind == AccessGateway.Lldap.LldapErrorKind.Rejected
                        ? Problem(400, "password-rejected", "O diretório recusou a senha. Escolha outra; a autorização continua válida.")
                        : Problem(503, "directory-unavailable", "O diretório está indisponível. A senha não foi definida; tente novamente mais tarde com a mesma autorização.");
                }
                catch (Exception e)
                {
                    // resultado desconhecido (falha depois do envio ou erro inesperado): não repete, não consome como sucesso, registra para reconciliação
                    log.LogWarning("set-password result=OutcomeUnknown type={Type}", e is AccessGateway.Lldap.LldapException ? "Ldap" : e.GetType().Name);
                    try { await store.MarkReconciliationAsync(claim.SetupId, "OutcomeUnknown", done); }
                    catch (Exception) { log.LogError("set-password reconciliation-record-failed"); }
                    return OutcomeUnknown();
                }

                var entry = AdminAuditEntry.TryCreate("system:password-setup", claim.PersonId.ToString("D"), AdminAuditOperation.SetPassword, http.TraceIdentifier);
                try
                {
                    if (entry is null || !await store.CompleteAsync(claim.SetupId, entry, done)) throw new InvalidOperationException("not recorded");
                }
                catch (Exception)
                {
                    // o LLDAP confirmou, mas o registro falhou: a senha PODE estar definida e o estado local não prova isso — reconciliação, sem afirmar sucesso nem repetir
                    log.LogError("set-password result=ConfirmedButNotRecorded");
                    try { await store.MarkReconciliationAsync(claim.SetupId, "RecordFailed", done); }
                    catch (Exception) { /* Applying vencido vira ReconciliationRequired na próxima consulta */ }
                    return OutcomeUnknown();
                }

                log.LogInformation("set-password result=PasswordConfigured");
                return Results.Json(new PasswordSetResponse(claim.PersonId, claim.Username, "PasswordConfigured", false,
                    "Senha definida. A conta continua BLOQUEADA até a ativação administrativa; ainda não é possível autenticar."));
            }).AllowAnonymous().WithMetadata(new PublicRateLimitedMarker());
            MapApplicationEndpoints(app);
            MapProfileEndpoints(app); // T09.10.8: perfil compartilhado /api/me (ProfileEndpoints.cs)
            MapAuthorizationEndpoints(app); // T09.9.2: vínculos OIDC ↔ PersonId (administração) e consulta de autorização efetiva (AuthorizationEndpoints.cs) // T09.9.1: catálogo de aplicações e permissões por usuário (ApplicationEndpoints.cs)
            return app;
        }

        /// <summary>
        /// Ativação/desativação: nenhuma regra de transição aqui (é do domínio via <see cref="IIdentityService"/>). Corpo: somente <c>expectedVersion</c>.
        /// Sucesso = 200 "concluído no PostgreSQL"; a projeção no diretório depende da outbox (nunca se afirma acesso habilitado).
        /// </summary>
        private static async Task<IResult> ChangeStatusAsync(string action, AdminAuditOperation op, string id, HttpContext http, AdminAuditWriter audit, Func<Guid, long, AdminAuditEntry, CancellationToken, Task<IdentityResult<IdentityView>>> change, ILoggerFactory lf, CancellationToken ct)
        {
            var entry = Actor(http, op);
            if (entry is null) return Unidentified();
            if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return await Rejected(audit, lf, entry, null, "InvalidId", Problem(400, "invalid-id", "Identificador inválido."));
            long? version;
            var forbidden = false;
            try
            {
                http.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 1024;
                using var doc = await System.Text.Json.JsonDocument.ParseAsync(http.Request.Body, cancellationToken: ct);
                if (doc.RootElement.ValueKind != System.Text.Json.JsonValueKind.Object) return await Rejected(audit, lf, entry, personId, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
                version = null;
                foreach (var p in doc.RootElement.EnumerateObject())
                {
                    if (string.Equals(p.Name, "expectedVersion", StringComparison.OrdinalIgnoreCase))
                        version = p.Value.ValueKind == System.Text.Json.JsonValueKind.Number && p.Value.TryGetInt64(out var n) ? n : 0;
                    else
                        forbidden = true; // o status não é editável por campo; só estes endpoints o alteram
                }
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                return await Rejected(audit, lf, entry, personId, "InvalidRequest", Problem(400, "invalid-request", "Corpo da requisição inválido."));
            }

            if (forbidden) return await Rejected(audit, lf, entry, personId, "ForbiddenField", Problem(400, "forbidden-field", "Somente expectedVersion é aceito neste endpoint."));
            if (version is null or < 1) return await Rejected(audit, lf, entry, personId, "InvalidVersion", Problem(400, "invalid-version", "expectedVersion é obrigatório e deve ser um inteiro positivo."));

            var result = await change(personId, version.Value, entry, ct);
            lf.CreateLogger("AdminApi").LogInformation("admin-{Action} result={Result} outcome={Outcome}", action, result.Succeeded ? "Done" : result.Error, result.Outcome); // sem dado pessoal nem identificador
            await RecordOutcomeAsync(audit, lf, entry, personId, result, version);
            if (result.Succeeded)
            {
                var v = result.Value;
                var changed = v.Version != version;
                return Results.Json(new StatusChangedResponse(v.PersonId, v.FullName, v.Username, v.Email, v.Phone, v.Status.ToString(), v.Version, changed,
                    changed ? "Pending" : "NotRequired",
                    changed ? "Status atualizado no PostgreSQL. A alteração no diretório (LLDAP) ainda depende do processamento da outbox; o acesso efetivo não foi alterado por esta requisição."
                            : "Nenhuma alteração: o status já era este. Nada foi enfileirado."));
            }

            return result.Error switch
            {
                ApplicationError.NotFound => Problem(404, "not-found", "Identidade não encontrada."),
                ApplicationError.VersionConflict => Problem(409, "version-conflict", "A identidade foi alterada por outra operação (versão desatualizada). Consulte a versão atual e reaplique; nada foi sobrescrito."),
                ApplicationError.InvalidTransition => Problem(409, "invalid-transition", "Transição de status não permitida a partir do estado atual."),
                ApplicationError.SelfDisable => Problem(409, "self-disable", "Um administrador não pode desativar a própria conta. Nada foi alterado."),
                ApplicationError.ActorDisabled => Problem(403, "actor-disabled", "A conta do administrador que fez o pedido está desativada. Nada foi alterado."),
                // T09.7.4: identidade criada por convite ainda não pronta (etapas gerais; nenhum segredo): nada foi alterado, enfileirado ou auditado como alteração
                ApplicationError.ActivationNotReady => Results.Json(new ProblemDetails
                {
                    Status = 409, Title = "O cadastro ainda não está pronto para ativação.", Type = "urn:accessgateway:problem:activation-not-ready",
                    Detail = "Há etapas pendentes do convite. Nada foi alterado.", Extensions = { ["pendingSteps"] = result.PendingSteps.ToArray() },
                }, statusCode: 409, contentType: "application/problem+json"),
                ApplicationError.StorageFailure when result.Outcome == StorageOutcome.NotApplied => Problem(503, "unavailable", "Serviço temporariamente indisponível. Nada foi alterado."),
                ApplicationError.StorageFailure => Results.Json(new ProblemDetails
                {
                    Status = 503, Title = "Resultado da alteração de status desconhecido.", Type = "urn:accessgateway:problem:outcome-unknown",
                    Detail = "A alteração pode ou não ter sido gravada. Não repita às cegas: consulte GET /api/admin/users/{id} e compare status e identityVersion.",
                    Extensions = { ["outcome"] = "unknown" },
                }, statusCode: 503, contentType: "application/problem+json"),
                _ => Problem(503, "unavailable", "Serviço temporariamente indisponível."),
            };
        }

        /// <summary>
        /// Ator = <c>iss</c> + <c>sub</c> do JWT JÁ validado (nunca username, e-mail nem o token). Só é chamado depois da autenticação e da política: uma tentativa recusada
        /// antes disso nem chega aqui, então nenhum evento com ator inventado é gerado. A correlação é o identificador da requisição gerado pelo servidor.
        /// </summary>
        private static AdminAuditEntry? Actor(HttpContext http, AdminAuditOperation operation)
        {
            http.Response.Headers["X-Correlation-Id"] = http.TraceIdentifier;
            return AdminAuditEntry.TryCreate(http.User.FindFirst("iss")?.Value, http.User.FindFirst("sub")?.Value, operation, http.TraceIdentifier);
        }

        /// <summary>Sem <c>iss</c>/<c>sub</c> utilizáveis não há como atribuir a ação: falha fechada, nada é executado.</summary>
        private static IResult Unidentified() => Problem(403, "actor-unidentified", "Não foi possível identificar o administrador autenticado.");

        /// <summary>Tentativa autorizada recusada pela borda (corpo/identificador/versão inválidos): registra e devolve a resposta já montada.</summary>
        private static async Task<IResult> Rejected(AdminAuditWriter audit, ILoggerFactory lf, AdminAuditEntry entry, Guid? personId, string code, IResult response, AdminAuditResult kind = AdminAuditResult.ValidationRejected)
        {
            if (!await audit.RecordAttemptAsync(entry, kind, personId, code, CancellationToken.None))
                lf.CreateLogger("AdminApi").LogWarning("audit-write-failed result={Result}", kind);
            return response;
        }

        /// <summary>
        /// Alteração CONFIRMADA já foi auditada dentro da transação (nada a fazer aqui). Sucesso sem mudança e todas as falhas viram registro de TENTATIVA,
        /// independente; se esse registro falhar, só se loga o fato (a resposta da operação não muda e uma operação incerta não vira confirmada nem negada).
        /// </summary>
        private static async Task RecordOutcomeAsync(AdminAuditWriter audit, ILoggerFactory lf, AdminAuditEntry entry, Guid? personId, IdentityResult<IdentityView> result, long? expectedVersion)
        {
            (AdminAuditResult Result, string Code)? attempt = result.Succeeded
                ? (expectedVersion is not null && result.Value.Version == expectedVersion ? (AdminAuditResult.NoChanges, "NoChange") : null)
                : result.Error switch
                {
                    ApplicationError.Validation => (AdminAuditResult.ValidationRejected, "Validation"),
                    ApplicationError.NoChanges => (AdminAuditResult.NoChanges, "NoFields"),
                    ApplicationError.Conflict => (AdminAuditResult.Conflict, "Conflict"),
                    ApplicationError.VersionConflict => (AdminAuditResult.VersionConflict, "VersionConflict"),
                    ApplicationError.NotFound => (AdminAuditResult.NotFound, "NotFound"),
                    ApplicationError.InvalidTransition => (AdminAuditResult.Failed, "InvalidTransition"),
                    ApplicationError.SelfDisable => (AdminAuditResult.Failed, "SelfDisable"),
                    ApplicationError.ActorDisabled => (AdminAuditResult.Failed, "ActorDisabled"),
                    ApplicationError.ActivationNotReady => (AdminAuditResult.Conflict, "ActivationNotReady"),
                    ApplicationError.CryptoFailure => (AdminAuditResult.Failed, "CryptoFailure"),
                    ApplicationError.StorageFailure when result.Outcome == StorageOutcome.Unknown => (AdminAuditResult.OutcomeUnknown, "StorageUnknown"),
                    _ => (AdminAuditResult.Failed, "StorageFailure"),
                };
            if (attempt is null) return;
            var target = personId ?? (result.Succeeded ? result.Value.PersonId : null);
            if (!await audit.RecordAttemptAsync(entry, attempt.Value.Result, target, attempt.Value.Code, CancellationToken.None))
                lf.CreateLogger("AdminApi").LogWarning("audit-write-failed result={Result}", attempt.Value.Result);
        }

        private static IResult Respond(ILoggerFactory lf, string kind, AdminReadResult r)
        {
            lf.CreateLogger("AdminApi").LogInformation("admin-lookup kind={Kind} result={Result}", kind, r.Outcome); // sem identificador nem dado pessoal
            if (r.Outcome == AdminReadOutcome.Found)
            {
                var v = r.Identity!;
                return Results.Json(new AdminUserResponse(v.PersonId, v.FullName, v.Username, v.Email, v.Phone, v.Status.ToString(), v.Version));
            }

            return r.Outcome switch
            {
                AdminReadOutcome.Invalid => Problem(400, "invalid-request", "Requisição inválida."),
                AdminReadOutcome.NotFound => Problem(404, "not-found", "Identidade não encontrada."),
                _ => Problem(503, "unavailable", "Serviço temporariamente indisponível."), // falha de armazenamento: nada de detalhe
            };
        }

        private static IResult Problem(int status, string code, string title)
            => Results.Json(new ProblemDetails { Status = status, Title = title, Type = $"urn:accessgateway:problem:{code}" }, statusCode: status, contentType: "application/problem+json");

        private static Task WriteProblem(HttpContext ctx, int status, string code, string title, bool bearer = false)
        {
            ctx.Response.StatusCode = status;
            if (bearer) ctx.Response.Headers.WWWAuthenticate = "Bearer";
            ctx.Response.ContentType = "application/problem+json";
            return ctx.Response.WriteAsJsonAsync(new ProblemDetails { Status = status, Title = title, Type = $"urn:accessgateway:problem:{code}" }, options: null, contentType: "application/problem+json");
        }

        private static NpgsqlDataSource CreateDataSource(AdminApiOptions.DatabaseOptions db, string applicationName)
        {
            var csb = new NpgsqlConnectionStringBuilder
            {
                Host = db.Host, Port = db.Port, Database = db.Name, Username = db.Username, ApplicationName = applicationName, Pooling = true, MaxPoolSize = 8, Timeout = 10, CommandTimeout = 15,
                SslMode = Enum.Parse<SslMode>(db.SslMode, ignoreCase: true), GssEncryptionMode = GssEncryptionMode.Disable,
            };
            var b = new NpgsqlDataSourceBuilder(csb.ConnectionString);
            b.UsePasswordProvider(_ => File.ReadAllText(db.PasswordFile).Trim(), (_, _) => new ValueTask<string>(File.ReadAllText(db.PasswordFile).Trim()));
            return b.Build();
        }
    }

}
