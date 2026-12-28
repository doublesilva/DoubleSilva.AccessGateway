using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authentication.OpenIdConnect;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.FileProviders;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.AspNetCore.Mvc;

AccessGateway.Web.Bff.BffApp.Build(args).Run();

namespace AccessGateway.Web.Bff
{
    /// <summary>Marcador do assembly (ponto de apoio para testes em processo).</summary>
    public sealed class BffMarker;

    public static class BffApp
    {
        public const string CookieScheme = "agw";
        public const string OidcScheme = "oidc";
        public const string CsrfItem = "agw.csrf";
        public const string AdminItem = "agw.admin";
        public const string CsrfHeader = "X-CSRF-Token";
        public const string HttpClientName = "admin-api";

        public static WebApplication Build(string[] args)
        {
            var builder = WebApplication.CreateBuilder(args);
            builder.Logging.AddFilter("Microsoft.AspNetCore", LogLevel.Warning); // o log de requisições do ASP.NET leva caminho e consulta (ids, buscas): fora
            builder.Logging.AddFilter("Microsoft.AspNetCore.Authentication", LogLevel.Error);

            builder.Services.AddSingleton<IValidateOptions<BffOptions>, BffOptionsValidator>();
            builder.Services.TryAddSingleton(TimeProvider.System);
            builder.Services.AddOptions<BffOptions>().Bind(builder.Configuration.GetSection(BffOptions.Section)).ValidateOnStart();
            builder.Services.AddSingleton<MemorySessionStore>();
            builder.Services.AddHttpClient(HttpClientName).ConfigureHttpClient((sp, c) =>
            {
                var o = sp.GetRequiredService<IOptions<BffOptions>>().Value;
                c.BaseAddress = new Uri(o.AdminApiBaseUrl);
                c.Timeout = TimeSpan.FromSeconds(o.UpstreamTimeoutSeconds);
            }).ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false, UseCookies = false });

            builder.Services.AddAuthentication(o =>
            {
                o.DefaultScheme = CookieScheme;
                o.DefaultChallengeScheme = OidcScheme;
            }).AddCookie(CookieScheme).AddOpenIdConnect(OidcScheme, _ => { });

            builder.Services.AddOptions<CookieAuthenticationOptions>(CookieScheme).Configure<IOptions<BffOptions>, MemorySessionStore>((c, bff, store) =>
            {
                var o = bff.Value;
                c.Cookie.Name = o.AllowInsecureCookies ? "agw.session" : "__Host-agw.session"; // __Host-: Secure, Path=/, sem Domain
                c.Cookie.HttpOnly = true;
                c.Cookie.SecurePolicy = o.AllowInsecureCookies ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
                c.Cookie.SameSite = SameSiteMode.Lax;
                c.Cookie.Path = "/";
                c.SessionStore = store;
                c.SlidingExpiration = false;
                c.ExpireTimeSpan = TimeSpan.FromMinutes(o.SessionMaxMinutes);
                c.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode = StatusCodes.Status401Unauthorized; return Task.CompletedTask; };
                c.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode = StatusCodes.Status403Forbidden; return Task.CompletedTask; };
            });

            builder.Services.AddOptions<OpenIdConnectOptions>(OidcScheme).Configure<IOptions<BffOptions>, TimeProvider>((c, bff, clock) =>
            {
                var o = bff.Value;
                c.Authority = o.Authority;
                if (o.MetadataAddress is not null) c.MetadataAddress = o.MetadataAddress;
                c.RequireHttpsMetadata = o.RequireHttpsMetadata;
                c.ClientId = o.ClientId;
                c.ClientSecret = File.ReadAllText(o.ClientSecretFile).Trim();
                c.ResponseType = "code";
                c.ResponseMode = "query";
                c.UsePkce = true;
                c.SaveTokens = true;
                c.GetClaimsFromUserInfoEndpoint = true; // o Authelia entrega name/preferred_username/email no userinfo (canal do servidor, com o access token)
                c.MapInboundClaims = false;
                c.CallbackPath = "/bff/callback";
                c.SignInScheme = CookieScheme;
                c.Scope.Clear();
                foreach (var s in o.Scopes.Split(' ', StringSplitOptions.RemoveEmptyEntries)) c.Scope.Add(s);
                c.CorrelationCookie.SameSite = SameSiteMode.Lax; // o retorno do Authelia é uma navegação GET de nível superior
                c.CorrelationCookie.SecurePolicy = o.AllowInsecureCookies ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
                c.NonceCookie.SameSite = SameSiteMode.Lax;
                c.NonceCookie.SecurePolicy = o.AllowInsecureCookies ? CookieSecurePolicy.SameAsRequest : CookieSecurePolicy.Always;
                c.TokenValidationParameters.NameClaimType = "name";
                c.TokenValidationParameters.ValidIssuer = o.Authority;
                c.Events.OnRemoteFailure = ctx =>
                {
                    // state/nonce/issuer inválidos, erro do provedor, usuário cancelou: nada de detalhe na URL nem em log; sem sessão
                    ctx.HandleResponse();
                    ctx.Response.Redirect("/admin/login-falhou");
                    return Task.CompletedTask;
                };
                c.Events.OnTicketReceived = ctx =>
                {
                    var access = ctx.Properties?.GetTokenValue("access_token");
                    var now = clock.GetUtcNow();
                    DateTimeOffset? tokenExp = null;
                    var admin = false;
                    if (access is not null)
                    {
                        try
                        {
                            var jwt = new JsonWebToken(access);
                            admin = jwt.Claims.Any(x => x.Type == o.GroupsClaim && x.Value == o.AdminGroup);
                            tokenExp = new DateTimeOffset(DateTime.SpecifyKind(jwt.ValidTo, DateTimeKind.Utc));
                        }
                        catch (ArgumentException)
                        {
                            admin = false;
                        }
                    }

                    var expires = tokenExp is { } t ? new[] { now.AddMinutes(o.SessionMaxMinutes), t.AddSeconds(-30) }.Min() : now;
                    if ((!admin && !o.ProfileEnabled) || expires <= now.AddSeconds(30))
                    {
                        // sem gateway-admin (ou token já vencendo): nenhuma sessão é criada; o React mostra "acesso negado".
                        // Com o Meu Perfil ligado, quem não é administrador também recebe sessão, restrita ao próprio perfil (as rotas administrativas conferem AdminItem).
                        ctx.HandleResponse();
                        ctx.Response.Redirect(admin || o.ProfileEnabled ? "/admin/login-falhou" : "/admin/acesso-negado");
                        return Task.CompletedTask;
                    }

                    ctx.Properties!.Items[AdminItem] = admin ? "1" : "0";
                    ctx.Properties.ExpiresUtc = expires;
                    ctx.Properties.IsPersistent = false;
                    ctx.Properties.Items[CsrfItem] = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');
                    ctx.Properties.StoreTokens(ctx.Properties.GetTokens().Where(x => x.Name == "access_token")); // só o necessário ao encaminhamento: sem id_token nem refresh_token
                    return Task.CompletedTask;
                };
            });

            var app = builder.Build();
            var options = app.Services.GetRequiredService<IOptions<BffOptions>>().Value;

            app.Use(async (ctx, next) =>
            {
                ctx.Response.Headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
                ctx.Response.Headers["X-Content-Type-Options"] = "nosniff";
                ctx.Response.Headers["X-Frame-Options"] = "DENY";
                ctx.Response.Headers["Referrer-Policy"] = "no-referrer";
                if (ctx.Request.Path.StartsWithSegments("/bff") || ctx.Request.Path.StartsWithSegments("/api")) ctx.Response.Headers.CacheControl = "no-store";
                await next();
            });
            app.UseAuthentication();

            app.MapGet("/bff/login", (string? returnUrl) => Results.Challenge(new AuthenticationProperties { RedirectUri = SafeLocalPath(returnUrl) }, [OidcScheme]));

            app.MapGet("/bff/user", async (HttpContext http) =>
            {
                var auth = await http.AuthenticateAsync(CookieScheme);
                if (!auth.Succeeded) return Results.Json(new { authenticated = false }, statusCode: StatusCodes.Status401Unauthorized);
                var p = auth.Principal!;
                string? Claim(string type) => p.FindFirst(type)?.Value;
                return Results.Json(new
                {
                    authenticated = true,
                    isAdmin = auth.Properties!.Items.TryGetValue(AdminItem, out var adm) ? adm == "1" : true, // sessões antigas (só administradores existiam)
                    name = Claim("name") ?? Claim("preferred_username") ?? Claim("email"),
                    username = Claim("preferred_username"),
                    email = Claim("email"),
                    csrfToken = auth.Properties!.Items[CsrfItem],
                    publicBaseUrl = options.PublicBaseUrl.TrimEnd('/'), // origem pública CONFIGURADA (nunca derivada de cabeçalhos da requisição): base dos links de convite
                    expiresAt = auth.Properties.ExpiresUtc,
                });
            });

            app.MapPost("/bff/logout", async (HttpContext http) =>
            {
                var auth = await http.AuthenticateAsync(CookieScheme);
                if (!auth.Succeeded) return Results.StatusCode(StatusCodes.Status204NoContent); // idempotente
                if (!CsrfValid(http, auth)) return Problem(403, "csrf-failed", "Requisição recusada.");
                await http.SignOutAsync(CookieScheme); // remove a sessão do servidor e o cookie (logout LOCAL: a sessão do Authelia não é encerrada)
                return Results.StatusCode(StatusCodes.Status204NoContent);
            });

            // Encerra também o login único: a página /logout do Authelia faz a saída e volta ao portal. Destino fixo, só da configuração (nada vem da requisição).
            app.MapGet("/bff/logout/authelia", () => Results.Redirect($"{options.Authority.TrimEnd('/')}/logout?rd={Uri.EscapeDataString(options.PublicBaseUrl.TrimEnd('/') + "/")}"));

            // Encaminhamento autenticado por LISTA FECHADA de rota+método (não é um proxy de /api/admin/*); o token vem da sessão, nunca do navegador.
            //   usuários (T09.8.1): /api/admin/users[/**] — GET, POST, PUT
            //   convites (T09.8.2): GET|POST /api/admin/invitations e POST /api/admin/invitations/{guid}/revoke
            //   perfil (T09.10.8), só com Bff:ProfileEnabled: GET /api/me e PUT /api/me/cpf para QUALQUER sessão (a API decide os atributos pelo cliente do token)
            if (options.ProfileEnabled)
            {
                app.Map("/api/me", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                    await ForwardProfile(http, clients, lf));
                app.Map("/api/me/cpf", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                    await Forward(http, clients, lf, adminOnly: false, "PUT"));
            }

            app.Map("/api/admin/users/{**rest}", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                await Forward(http, clients, lf, "GET", "POST", "PUT"));
            app.Map("/api/admin/users", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                await Forward(http, clients, lf, "GET", "POST", "PUT"));
            app.Map("/api/admin/invitations", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                await Forward(http, clients, lf, "GET", "POST"));
            //   auditoria (T09.8.3): SOMENTE GET /api/admin/audit-events (consulta; não existe rota de alteração ou exclusão)
            app.Map("/api/admin/audit-events", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                await Forward(http, clients, lf, "GET"));
            app.Map("/api/admin/invitations/{id:guid}/revoke", async (HttpContext http, IHttpClientFactory clients, ILoggerFactory lf) =>
                await Forward(http, clients, lf, "POST"));
            app.Map("/api/{**rest}", () => Problem(404, "not-found", "Recurso inexistente."));
            app.Map("/bff/{**rest}", () => Problem(404, "not-found", "Recurso inexistente."));

            if (!string.IsNullOrWhiteSpace(options.WebRoot))
            {
                var files = new PhysicalFileProvider(Path.GetFullPath(options.WebRoot));
                app.UseStaticFiles(new StaticFileOptions { FileProvider = files, OnPrepareResponse = c => { if (c.File.Name == "index.html") c.Context.Response.Headers.CacheControl = "no-store"; } });
                app.MapFallback(async (HttpContext http) =>
                {
                    if (!HttpMethods.IsGet(http.Request.Method) || Path.HasExtension(http.Request.Path.Value)) return Results.NotFound();
                    http.Response.Headers.CacheControl = "no-store";
                    return Results.File(files.GetFileInfo("index.html").PhysicalPath!, "text/html; charset=utf-8");
                });
            }

            return app;
        }

        /// <summary>Só caminhos locais absolutos; qualquer outra coisa (URL externa, //host, \\) vira a raiz da área administrativa.</summary>
        public static string SafeLocalPath(string? returnUrl)
        {
            const string fallback = "/admin/usuarios";
            if (returnUrl == "/perfil") return returnUrl; // Meu Perfil (T09.10.8): o único destino local fora de /admin
            if (string.IsNullOrEmpty(returnUrl) || returnUrl.Length > 200 || returnUrl[0] != '/' || returnUrl.StartsWith("//", StringComparison.Ordinal) || returnUrl.Contains('\\') || returnUrl.Any(char.IsControl)) return fallback;
            return returnUrl.StartsWith("/admin", StringComparison.Ordinal) ? returnUrl : fallback;
        }

        private static IResult Problem(int status, string code, string title)
            => Results.Json(new ProblemDetails { Status = status, Title = title, Type = $"urn:accessgateway:problem:{code}" }, statusCode: status, contentType: "application/problem+json");

        /// <summary>Token de sincronização por sessão (cabeçalho) + conferência de Origin/Sec-Fetch-Site. SameSite=Lax do cookie é a terceira camada.</summary>
        private static bool CsrfValid(HttpContext http, AuthenticateResult auth)
        {
            if (auth.Properties?.Items.TryGetValue(CsrfItem, out var expected) != true || string.IsNullOrEmpty(expected)) return false;
            var header = http.Request.Headers[CsrfHeader];
            if (header.Count != 1 || header[0] is not { Length: > 0 } got) return false;
            if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(got), Encoding.UTF8.GetBytes(expected))) return false;
            var origin = http.Request.Headers.Origin;
            if (origin.Count > 0)
            {
                if (origin.Count != 1 || !Uri.TryCreate(origin[0], UriKind.Absolute, out var o)) return false;
                if (!string.Equals(o.Authority, http.Request.Host.Value, StringComparison.OrdinalIgnoreCase)) return false;
            }
            else if (http.Request.Headers.TryGetValue("Sec-Fetch-Site", out var site) && site.Count > 0 && site[0] is not ("same-origin" or "none"))
            {
                return false;
            }

            return true;
        }

        private static readonly string[] ForwardedResponseHeaders = ["Content-Type", "Retry-After", "X-Correlation-Id", "Idempotent-Replayed", "Location"];

        // Somente a leitura do próprio perfil admite Bearer sem cookie. O BFF é transporte, não outro
        // validador JWT: a política Profile da API continua validando assinatura, emissor, audience,
        // validade, sujeito e concessão do cliente. Nunca aproveitar a sessão diante de Bearer inválido.
        private static Task<IResult> ForwardProfile(HttpContext http, IHttpClientFactory clients, ILoggerFactory lf)
        {
            http.Response.Headers.Vary = "Authorization, Cookie";
            if (!http.Request.Headers.ContainsKey("Authorization")) return Forward(http, clients, lf, adminOnly: false, "GET");
            if (!HttpMethods.IsGet(http.Request.Method)) return Task.FromResult(Problem(405, "method-not-allowed", "Método não permitido."));
            if (http.Request.QueryString.HasValue) return Task.FromResult(Problem(400, "invalid-query", "Este recurso não aceita parâmetros."));
            var headers = http.Request.Headers.Authorization;
            if (headers.Count != 1 || headers[0] is not { Length: > 0 and <= 16400 } header
                || !System.Net.Http.Headers.AuthenticationHeaderValue.TryParse(header, out var authorization)
                || !string.Equals(authorization.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)
                || authorization.Parameter is not { Length: > 0 and <= 16384 } access
                || access.Any(c => char.IsWhiteSpace(c) || c == ','))
                return Task.FromResult(Problem(401, "unauthenticated", "Autenticação necessária."));
            return ForwardAuthenticated(http, clients, lf, access, unsafeMethod: false, cookieSession: false);
        }

        private static Task<IResult> Forward(HttpContext http, IHttpClientFactory clients, ILoggerFactory lf, params string[] allowedMethods)
            => Forward(http, clients, lf, adminOnly: true, allowedMethods);

        private static async Task<IResult> Forward(HttpContext http, IHttpClientFactory clients, ILoggerFactory lf, bool adminOnly, params string[] allowedMethods)
        {
            var auth = await http.AuthenticateAsync(CookieScheme);
            if (!auth.Succeeded) return Problem(401, "unauthenticated", "Sessão ausente ou expirada.");
            if (adminOnly && auth.Properties!.Items.TryGetValue(AdminItem, out var isAdmin) && isAdmin != "1") return Problem(403, "forbidden", "Sem autorização administrativa."); // sessão de perfil não administra
            if (!allowedMethods.Contains(http.Request.Method, StringComparer.Ordinal)) return Problem(405, "method-not-allowed", "Método não permitido.");
            var unsafeMethod = !(HttpMethods.IsGet(http.Request.Method) || HttpMethods.IsHead(http.Request.Method));
            if (unsafeMethod && !CsrfValid(http, auth)) return Problem(403, "csrf-failed", "Requisição recusada.");
            var access = auth.Properties!.GetTokenValue("access_token");
            if (access is null) { await http.SignOutAsync(CookieScheme); return Problem(401, "unauthenticated", "Sessão ausente ou expirada."); }

            return await ForwardAuthenticated(http, clients, lf, access, unsafeMethod, cookieSession: true);
        }

        private static async Task<IResult> ForwardAuthenticated(HttpContext http, IHttpClientFactory clients, ILoggerFactory lf, string access, bool unsafeMethod, bool cookieSession)
        {
            using var request = new HttpRequestMessage(new HttpMethod(http.Request.Method), http.Request.Path.Value + http.Request.QueryString.Value);
            request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", access);
            request.Headers.Accept.ParseAdd("application/json");
            if (http.Request.Headers.TryGetValue("Idempotency-Key", out var idem) && idem.Count == 1) request.Headers.TryAddWithoutValidation("Idempotency-Key", idem[0]);
            if (unsafeMethod)
            {
                http.Features.Get<IHttpMaxRequestBodySizeFeature>()?.MaxRequestBodySize = 16 * 1024;
                byte[] body;
                try
                {
                    using var ms = new MemoryStream();
                    await http.Request.Body.CopyToAsync(ms, http.RequestAborted);
                    body = ms.ToArray();
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    return Problem(413, "payload-too-large", "Corpo da requisição grande demais.");
                }

                request.Content = new ByteArrayContent(body);
                if (http.Request.ContentType is { } ct) request.Content.Headers.TryAddWithoutValidation("Content-Type", ct);
            }

            HttpResponseMessage response;
            try
            {
                response = await clients.CreateClient(HttpClientName).SendAsync(request, HttpCompletionOption.ResponseHeadersRead, http.RequestAborted);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                lf.CreateLogger("Bff").LogWarning("upstream-failed method={Method}", http.Request.Method); // sem caminho, consulta ou corpo
                return Results.Json(new ProblemDetails
                {
                    Status = 503, Title = unsafeMethod ? "Resultado desconhecido." : "Serviço temporariamente indisponível.", Type = $"urn:accessgateway:problem:{(unsafeMethod ? "outcome-unknown" : "unavailable")}",
                    Extensions = { ["outcome"] = unsafeMethod ? "unknown" : "notApplicable" },
                }, statusCode: 503, contentType: "application/problem+json");
            }

            using (response)
            {
                if (!cookieSession)
                    lf.CreateLogger("Bff.Profile").LogInformation("profile-forward stage={Stage} status={Status}", "ApiResponse", (int)response.StatusCode);
                if (response.StatusCode == System.Net.HttpStatusCode.Unauthorized)
                {
                    if (cookieSession) await http.SignOutAsync(CookieScheme); // Bearer rejeitado não apaga uma sessão de navegador independente
                    return Problem(401, "unauthenticated", "Sessão ausente ou expirada.");
                }

                http.Response.StatusCode = (int)response.StatusCode;
                foreach (var h in ForwardedResponseHeaders)
                {
                    if (response.Headers.TryGetValues(h, out var v) || response.Content.Headers.TryGetValues(h, out v)) http.Response.Headers[h] = v.ToArray();
                }

                await response.Content.CopyToAsync(http.Response.Body, http.RequestAborted);
                return Results.Empty;
            }
        }
    }
}
