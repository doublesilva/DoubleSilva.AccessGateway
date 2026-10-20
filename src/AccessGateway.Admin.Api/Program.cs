using System.Net.Mime;
using AccessGateway.Admin.Api;
using AccessGateway.Identity.Persistence;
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
    }

    /// <summary>Resposta de consulta: nenhum dado de CPF (nem cifra, HMAC ou chave).</summary>
    public sealed record AdminUserResponse(Guid PersonId, string FullName, string Username, string Email, string? Phone, string Status, long IdentityVersion);


    /// <summary>Marcador do assembly (ponto de apoio para testes em processo).</summary>
    public sealed class AdminApiMarker;

    public static class AdminApiApp
    {
        public static WebApplication Build(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);
            // O log de requisições do ASP.NET contém o caminho (id/username): fora do nível de informação. Os logs próprios abaixo não levam dados pessoais.
            builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning);

            builder.Services.AddSingleton<IValidateOptions<AdminApiOptions>, AdminApiOptionsValidator>();
            // Falha fechada: a validação roda na partida do host (ValidateOnStart); sem configuração válida o processo não escuta (nada de modo anônimo).
            builder.Services.AddOptions<AdminApiOptions>().Bind(builder.Configuration.GetSection(AdminApiOptions.Section)).ValidateOnStart();

            builder.Services.AddSingleton(sp => CreateDataSource(sp.GetRequiredService<IOptions<AdminApiOptions>>().Value.Database));
            builder.Services.AddSingleton<IAdminIdentityReader>(sp => new AdminIdentityReader(sp.GetRequiredService<NpgsqlDataSource>())); // leitura pela visão sem CPF; nenhum componente de CPF é registrado

            builder.Services.AddAuthentication(JwtBearerDefaults.AuthenticationScheme).AddJwtBearer();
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

            builder.Services.AddAuthorization();
            builder.Services.AddOptions<Microsoft.AspNetCore.Authorization.AuthorizationOptions>().Configure<IOptions<AdminApiOptions>>((a, o) =>
            {
                var authz = o.Value.Authorization;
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

            app.MapGet("/health", () => Results.Json(new { status = "ok" })).AllowAnonymous();
            app.MapGet("/health/ready", async (NpgsqlDataSource ds, CancellationToken ct) =>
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

            var users = app.MapGroup("/api/admin/users").RequireAuthorization(AdminApiPolicies.Admin);
            users.MapGet("/{id}", async (string id, IAdminIdentityReader svc, ILoggerFactory lf, HttpContext http, CancellationToken ct) =>
            {
                if (!Guid.TryParse(id, out var personId) || personId == Guid.Empty) return Problem(400, "invalid-id", "Identificador inválido.");
                return Respond(lf, "by-id", await svc.GetByIdAsync(personId, ct));
            });
            users.MapGet("/by-username/{username}", async (string username, IAdminIdentityReader svc, ILoggerFactory lf, CancellationToken ct)
                => Respond(lf, "by-username", await svc.GetByUsernameAsync(username, ct)));
            return app;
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

        private static NpgsqlDataSource CreateDataSource(AdminApiOptions.DatabaseOptions db)
        {
            var csb = new NpgsqlConnectionStringBuilder
            {
                Host = db.Host, Port = db.Port, Database = db.Name, Username = db.Username, ApplicationName = "agw-admin-api", Pooling = true, MaxPoolSize = 8, Timeout = 10, CommandTimeout = 15,
                SslMode = Enum.Parse<SslMode>(db.SslMode, ignoreCase: true), GssEncryptionMode = GssEncryptionMode.Disable,
            };
            var b = new NpgsqlDataSourceBuilder(csb.ConnectionString);
            b.UsePasswordProvider(_ => File.ReadAllText(db.PasswordFile).Trim(), (_, _) => new ValueTask<string>(File.ReadAllText(db.PasswordFile).Trim()));
            return b.Build();
        }
    }

}
