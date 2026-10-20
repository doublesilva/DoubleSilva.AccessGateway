using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.7.1 — POST/GET /api/admin/invitations. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiInvitationTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private const string Path = "/api/admin/invitations";

    private static int _seq;

    private static string NewEmail() => $"convidado{Interlocked.Increment(ref _seq)}.{Guid.NewGuid():N}"[..40] + "@example.test";

    private static HttpRequestMessage Post(object body, string? token) => Body(HttpMethod.Post, Path, body, token);

    private static HttpRequestMessage Body(HttpMethod m, string path, object body, string? token)
    {
        var r = new HttpRequestMessage(m, path) { Content = new StringContent(JsonSerializer.Serialize(body), Encoding.UTF8, "application/json") };
        if (token is not null) r.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
        return r;
    }

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpRequestMessage r, HttpClient? client = null)
    {
        var (s, b, res) = await Http.SendAsync(client ?? f.Client, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Invite(string email, object? extra = null, string? token = null, HttpClient? client = null)
        => Send(Post(extra is null ? new { email } : new { email, validityHours = extra }, token ?? f.AdminToken), client);

    private async Task<long> Count(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToInt64(await cmd.ExecuteScalarAsync());
    }

    private async Task Admin(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<string[]> Strings(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await using var r = await cmd.ExecuteReaderAsync();
        var l = new List<string>();
        while (await r.ReadAsync()) l.Add(r.GetString(0));
        return l.ToArray();
    }

    private static byte[] Raw(string token) => Convert.FromBase64String(token["agwi_".Length..].Replace('-', '+').Replace('_', '/') + "=");

    private static void AssertSanitized(string body)
    {
        foreach (var forbidden in new[] { "Exception", "   at ", "Npgsql", "SELECT ", "identity.", "StackTrace", "password", "Host=" })
            Assert.DoesNotContain(forbidden, body, StringComparison.OrdinalIgnoreCase);
    }

    // ---------- criação ----------

    [LabFact]
    public async Task Criacao_valida_devolve_o_token_uma_unica_vez_sem_cache_e_o_banco_guarda_so_o_hash()
    {
        var email = NewEmail();
        var (status, j, body, res) = await Invite(email);
        Assert.Equal(HttpStatusCode.Created, status);
        Assert.Contains("no-store", res.Headers.CacheControl!.ToString());
        Assert.Equal("no-cache", res.Headers.Pragma.ToString());
        Assert.Equal(["createdAt", "email", "expiresAt", "invitationId", "status", "token", "tokenNotice"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        var token = j.GetProperty("token").GetString()!;
        Assert.StartsWith("agwi_", token);
        Assert.Equal(5 + 43, token.Length); // 256 bits em base64url, sem preenchimento
        Assert.Equal(32, Raw(token).Length);
        Assert.Equal(email, j.GetProperty("email").GetString());
        Assert.Equal("Pending", j.GetProperty("status").GetString());
        Assert.Contains("UMA única vez", j.GetProperty("tokenNotice").GetString());
        var created = j.GetProperty("createdAt").GetDateTimeOffset();
        Assert.Equal(TimeSpan.FromHours(72), j.GetProperty("expiresAt").GetDateTimeOffset() - created); // validade padrão
        var id = j.GetProperty("invitationId").GetGuid();

        // banco: SHA-256 do token; nenhuma forma do token em claro
        var expectedHash = Convert.ToHexString(SHA256.HashData(Raw(token))).ToLowerInvariant();
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND encode(token_hash, 'hex') = '{expectedHash}' AND email = '{email}' AND consumed_at IS NULL AND revoked_at IS NULL"));
        var dump = (await Strings("SELECT row_to_json(i)::text FROM identity.invitations i")).Concat(await Strings("SELECT row_to_json(a)::text FROM identity.admin_audit_events a")).ToArray();
        foreach (var form in new[] { token, token[5..], Convert.ToBase64String(Raw(token)), Convert.ToHexString(Raw(token)).ToLowerInvariant() }) Assert.DoesNotContain(dump, row => row.Contains(form, StringComparison.OrdinalIgnoreCase));
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.identities WHERE email = '{email}'")); // não cria identidade
        AssertSanitized(body);
    }

    [LabFact]
    public async Task Tokens_sao_aleatorios_distintos_e_nao_recuperaveis_pelos_GET()
    {
        var tokens = new List<string>();
        for (var i = 0; i < 25; i++) tokens.Add((await Invite(NewEmail())).Json.GetProperty("token").GetString()!);
        Assert.Equal(25, tokens.Distinct().Count());
        Assert.Equal(25, tokens.Select(t => Convert.ToHexString(Raw(t))).Distinct().Count());
        Assert.True(tokens.SelectMany(t => Raw(t)).Distinct().Count() > 128); // distribuição ampla de bytes (alta entropia)
        var (_, _, body, _) = await Send(Http.Get(Path + "?pageSize=100", f.AdminToken));
        foreach (var t in tokens) Assert.DoesNotContain(t[5..], body);
        foreach (var t in tokens) Assert.DoesNotContain(Convert.ToHexString(SHA256.HashData(Raw(t))), body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Convert.ToBase64String(SHA256.HashData(Raw(tokens[0]))), body);
    }

    [LabFact]
    public async Task Validade_dentro_dos_limites_configurados_ou_400()
    {
        foreach (var hours in new[] { 1, 24, 168 })
        {
            var (s, j, _, _) = await Invite(NewEmail(), hours);
            Assert.Equal(HttpStatusCode.Created, s);
            Assert.Equal(TimeSpan.FromHours(hours), j.GetProperty("expiresAt").GetDateTimeOffset() - j.GetProperty("createdAt").GetDateTimeOffset());
        }

        var before = await Count("SELECT count(*) FROM identity.invitations");
        foreach (var hours in new object[] { 0, -1, 169, 100000, "abc", 1.5 })
        {
            var (s, j, _, _) = await Invite(NewEmail(), hours);
            Assert.Equal(HttpStatusCode.BadRequest, s);
            Assert.True(j.GetProperty("type").GetString()!.EndsWith("invalid-validity") || j.GetProperty("type").GetString()!.EndsWith("invalid-request"), hours.ToString());
        }

        Assert.Equal(before, await Count("SELECT count(*) FROM identity.invitations"));
        // limites vindos da configuração
        var cfg = f.Lab.Config();
        cfg["AdminApi:Invitations:MinValidityHours"] = "2";
        cfg["AdminApi:Invitations:DefaultValidityHours"] = "4";
        cfg["AdminApi:Invitations:MaxValidityHours"] = "6";
        await using var factory = f.Lab.Factory(cfg);
        using var client = factory.CreateClient();
        Assert.Equal(HttpStatusCode.BadRequest, (await Invite(NewEmail(), 1, null, client)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Invite(NewEmail(), 7, null, client)).Status);
        Assert.Equal(HttpStatusCode.Created, (await Invite(NewEmail(), 6, null, client)).Status);
        var def = await Invite(NewEmail(), null, null, client);
        Assert.Equal(TimeSpan.FromHours(4), def.Json.GetProperty("expiresAt").GetDateTimeOffset() - def.Json.GetProperty("createdAt").GetDateTimeOffset());
    }

    [LabFact]
    public async Task Email_invalido_ou_ausente_devolve_400_sem_ecoar_o_valor_e_sem_criar()
    {
        var before = await Count("SELECT count(*) FROM identity.invitations");
        foreach (var bad in new[] { "isto-nao-e-email-secreto", "", "a b@example.test", "@example.test", "x@", new string('a', 300) + "@example.test" })
        {
            var (s, j, body, _) = await Invite(bad);
            Assert.Equal(HttpStatusCode.BadRequest, s);
            Assert.Equal("urn:accessgateway:problem:validation", j.GetProperty("type").GetString());
            Assert.Contains("Email", j.GetProperty("errors").EnumerateArray().Select(e => e.GetProperty("field").GetString()).ToArray());
            if (bad.Length is > 3 and < 100) Assert.DoesNotContain(bad, body);
        }

        Assert.Equal(HttpStatusCode.BadRequest, (await Send(Post(new { }, f.AdminToken))).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Send(new HttpRequestMessage(HttpMethod.Post, Path) { Headers = { Authorization = new("Bearer", f.AdminToken) }, Content = new StringContent("{ilegivel", Encoding.UTF8, "application/json") })).Status);
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.invitations"));
    }

    [LabFact]
    public async Task Email_de_identidade_ja_cadastrada_devolve_409_sem_criar_convite()
    {
        var before = await Count("SELECT count(*) FROM identity.invitations");
        foreach (var email in new[] { "maria.souza@example.test", "MARIA.SOUZA@Example.Test" }) // a identidade semeada pelo laboratório (e-mail normalizado)
        {
            var (s, j, body, _) = await Invite(email);
            Assert.Equal(HttpStatusCode.Conflict, s);
            Assert.Equal("urn:accessgateway:problem:conflict", j.GetProperty("type").GetString());
            Assert.Equal(["Email"], j.GetProperty("fields").EnumerateArray().Select(x => x.GetString()!).ToArray());
            Assert.DoesNotContain("token", body, StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal(before, await Count("SELECT count(*) FROM identity.invitations"));
    }

    [LabFact]
    public async Task Convite_repetido_para_o_mesmo_email_enquanto_ativo_e_liberado_por_revogacao_expiracao_ou_consumo()
    {
        var email = NewEmail();
        Assert.Equal(HttpStatusCode.Created, (await Invite(email)).Status);
        var (s, j, body, _) = await Invite(email.ToUpperInvariant());
        Assert.Equal(HttpStatusCode.Conflict, s);
        Assert.Equal("urn:accessgateway:problem:invitation-already-pending", j.GetProperty("type").GetString());
        Assert.DoesNotContain("agwi_", body);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE email = '{email}'"));

        await Admin($"UPDATE identity.invitations SET revoked_at = now() WHERE email = '{email}' AND revoked_at IS NULL"); // revogado libera
        Assert.Equal(HttpStatusCode.Created, (await Invite(email)).Status);
        await Admin($"UPDATE identity.invitations SET consumed_at = now() WHERE email = '{email}' AND revoked_at IS NULL AND consumed_at IS NULL"); // consumido libera
        Assert.Equal(HttpStatusCode.Created, (await Invite(email)).Status);

        var expired = NewEmail();
        await Admin($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) VALUES (gen_random_uuid(), '{expired}', decode('{Convert.ToHexString(RandomNumberGenerator.GetBytes(32))}', 'hex'), 'https://i', 's', now() - interval '3 days', now() - interval '1 day')");
        Assert.Equal(HttpStatusCode.Created, (await Invite(expired)).Status); // expirado libera
    }

    [LabFact]
    public async Task Limite_diario_de_convites_por_destinatario()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:Invitations:MaxPerEmailPerDay"] = "2";
        await using var factory = f.Lab.Factory(cfg);
        using var client = factory.CreateClient();
        var email = NewEmail();
        for (var i = 0; i < 2; i++)
        {
            Assert.Equal(HttpStatusCode.Created, (await Invite(email, null, null, client)).Status);
            await Admin($"UPDATE identity.invitations SET revoked_at = now() WHERE email = '{email}' AND revoked_at IS NULL");
        }

        var (s, j, _, _) = await Invite(email, null, null, client);
        Assert.Equal(HttpStatusCode.Conflict, s);
        Assert.Equal("urn:accessgateway:problem:invitation-limit-reached", j.GetProperty("type").GetString());
        Assert.Equal(2, await Count($"SELECT count(*) FROM identity.invitations WHERE email = '{email}'"));
        Assert.Equal(HttpStatusCode.Created, (await Invite(NewEmail(), null, null, client)).Status); // outro destinatário não é afetado
    }

    [LabFact]
    public async Task Criacoes_simultaneas_para_o_mesmo_email_geram_um_convite_e_um_unico_token()
    {
        var email = NewEmail();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Invite(email)));
        Assert.Equal(1, results.Count(r => r.Status == HttpStatusCode.Created));
        Assert.Equal(9, results.Count(r => r.Status == HttpStatusCode.Conflict && r.Json.GetProperty("type").GetString()!.EndsWith("invitation-already-pending")));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE email = '{email}'"));
        Assert.Equal(1, results.Count(r => r.Body.Contains("agwi_"))); // só o vencedor recebe token
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.invitations i ON i.created_at = a.occurred_at WHERE a.operation = 'CreateInvitation' AND a.confirmed_change AND i.email = '{email}'"));
    }

    // ---------- listagem ----------

    [LabFact]
    public async Task Listagem_paginada_com_filtros_por_status_e_email_sem_token_nem_hash()
    {
        var emails = Enumerable.Range(0, 6).Select(_ => NewEmail()).ToArray();
        var tokens = new List<string>();
        foreach (var e in emails) tokens.Add((await Invite(e)).Json.GetProperty("token").GetString()!);
        await Admin($"UPDATE identity.invitations SET revoked_at = now() WHERE email = '{emails[0]}'");
        await Admin($"UPDATE identity.invitations SET consumed_at = now() WHERE email = '{emails[1]}'");
        var past = NewEmail();
        await Admin($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) VALUES (gen_random_uuid(), '{past}', decode('{Convert.ToHexString(RandomNumberGenerator.GetBytes(32))}', 'hex'), 'https://i', 's', now() - interval '3 days', now() - interval '1 day')");

        var (s, j, body, res) = await Send(Http.Get(Path + "?pageSize=100", f.AdminToken));
        Assert.Equal(HttpStatusCode.OK, s);
        Assert.Contains("no-store", res.Headers.CacheControl!.ToString());
        Assert.Equal(["items", "page", "pageSize", "totalCount", "totalPages"], j.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        foreach (var item in j.GetProperty("items").EnumerateArray())
            Assert.Equal(["consumedAt", "createdAt", "email", "expiresAt", "invitationId", "inviterIssuer", "inviterSubject", "revokedAt", "status"], item.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        foreach (var t in tokens) Assert.DoesNotContain(t[5..], body);
        Assert.DoesNotContain("tokenHash", body, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("agwi_", body);

        async Task<string> StatusOf(string email) => (await Send(Http.Get(Path + "?email=" + Uri.EscapeDataString(email), f.AdminToken))).Json.GetProperty("items")[0].GetProperty("status").GetString()!;
        Assert.Equal(["Revoked", "Consumed", "Pending", "Pending", "Pending", "Pending", "Expired"], [await StatusOf(emails[0]), await StatusOf(emails[1]), await StatusOf(emails[2]), await StatusOf(emails[3]), await StatusOf(emails[4]), await StatusOf(emails[5]), await StatusOf(past)]);

        async Task<JsonElement> Q(string q) => (await Send(Http.Get(Path + q, f.AdminToken))).Json;
        foreach (var status in new[] { "Pending", "Expired", "Revoked", "Consumed" })
        {
            var r = await Q($"?status={status}&pageSize=100");
            Assert.All(r.GetProperty("items").EnumerateArray(), i => Assert.Equal(status, i.GetProperty("status").GetString()));
            Assert.True(r.GetProperty("items").GetArrayLength() <= r.GetProperty("totalCount").GetInt64() && r.GetProperty("totalCount").GetInt64() >= 1);
        }

        Assert.Equal(1, (await Q($"?email={Uri.EscapeDataString(emails[0].ToUpperInvariant())}")).GetProperty("totalCount").GetInt64()); // e-mail normalizado
        Assert.Equal(0, (await Q($"?email={Uri.EscapeDataString(emails[0])}&status=Pending")).GetProperty("totalCount").GetInt64());
        Assert.Equal(1, (await Q($"?email={Uri.EscapeDataString(past)}&status=Expired")).GetProperty("totalCount").GetInt64());
        var total = (await Q("?pageSize=100")).GetProperty("totalCount").GetInt64();
        var seen = new List<string>();
        for (var p = 1; p <= (int)((total + 4) / 5) + 1; p++) seen.AddRange((await Q($"?page={p}&pageSize=5")).GetProperty("items").EnumerateArray().Select(i => i.GetProperty("invitationId").GetString()!));
        Assert.Equal(total, seen.Count);
        Assert.Equal(seen.Count, seen.Distinct().Count());

        foreach (var q in new[] { "?page=0", "?pageSize=101", "?status=pending", "?status=Inventado", "?email=nao-e-email", "?email=", "?status=Pending&status=Expired", "?campoSecreto=1", "?page=x" })
        {
            var (bs, bj, bb, _) = await Send(Http.Get(Path + q, f.AdminToken));
            Assert.True(bs == HttpStatusCode.BadRequest, $"{q} devolveu {(int)bs}");
            Assert.Equal("urn:accessgateway:problem:invalid-query", bj.GetProperty("type").GetString());
            Assert.DoesNotContain("campoSecreto", bb);
        }
    }

    // ---------- auditoria ----------

    [LabFact]
    public async Task Auditoria_registra_criacao_confirmada_e_tentativas_sem_token_email_ou_hash()
    {
        var email = NewEmail();
        var (_, j, _, r1) = await Invite(email);
        var token = j.GetProperty("token").GetString()!;
        var corr1 = r1.Headers.GetValues("X-Correlation-Id").Single();
        var (_, _, _, r2) = await Invite(email); // pendente
        var (_, _, _, r3) = await Invite("maria.souza@example.test"); // identidade existente
        var (_, _, _, r4) = await Invite("invalido");
        var (_, _, _, r5) = await Invite(NewEmail(), 100000);
        async Task<(string Result, bool Confirmed, string? Code)> Ev(HttpResponseMessage r)
        {
            var rows = await Strings($"SELECT result || '|' || confirmed_change || '|' || coalesce(error_code, '-') FROM identity.admin_audit_events WHERE operation = 'CreateInvitation' AND correlation_id = '{r.Headers.GetValues("X-Correlation-Id").Single()}'");
            var p = Assert.Single(rows).Split('|');
            return (p[0], bool.Parse(p[1]), p[2] == "-" ? null : p[2]);
        }

        Assert.Equal(("Succeeded", true, (string?)null), await Ev(r1));
        Assert.Equal(("Conflict", false, "InvitationPending"), await Ev(r2));
        Assert.Equal(("Conflict", false, "IdentityExists"), await Ev(r3));
        Assert.Equal(("ValidationRejected", false, "Validation"), await Ev(r4));
        Assert.Equal(("ValidationRejected", false, "InvalidValidity"), await Ev(r5));
        // mesma transação: carimbo do evento = criação do convite
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.invitations i ON i.created_at = a.occurred_at WHERE a.correlation_id = '{corr1}' AND i.email = '{email}' AND a.person_id IS NULL"));
        var dump = string.Join('\n', await Strings("SELECT row_to_json(a)::text FROM identity.admin_audit_events a WHERE operation = 'CreateInvitation'"));
        foreach (var secret in new[] { token, token[5..], email, "invalido", Convert.ToHexString(SHA256.HashData(Raw(token))), Convert.ToBase64String(SHA256.HashData(Raw(token))) }) Assert.DoesNotContain(secret, dump, StringComparison.OrdinalIgnoreCase);
    }

    [LabFact]
    public async Task Falha_da_auditoria_confirmada_desfaz_o_convite_e_nao_entrega_token()
    {
        await Admin("CREATE FUNCTION public.lab_fail_audit_inv() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na auditoria'; END $$; "
                    + "CREATE TRIGGER lab_fail_audit_inv BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change) EXECUTE FUNCTION public.lab_fail_audit_inv()");
        var email = NewEmail();
        try
        {
            var (s, _, body, _) = await Invite(email);
            Assert.Equal(HttpStatusCode.ServiceUnavailable, s);
            Assert.DoesNotContain("agwi_", body);
            Assert.DoesNotContain("falha de laboratorio", body);
            AssertSanitized(body);
            Assert.Equal(0, await Count($"SELECT count(*) FROM identity.invitations WHERE email = '{email}'"));
        }
        finally
        {
            await Admin("DROP TRIGGER IF EXISTS lab_fail_audit_inv ON identity.admin_audit_events; DROP FUNCTION IF EXISTS public.lab_fail_audit_inv()");
        }

        Assert.Equal(HttpStatusCode.Created, (await Invite(email)).Status); // o e-mail não ficou preso
    }

    [LabFact]
    public async Task Banco_indisponivel_devolve_503_sem_token_e_a_listagem_nunca_vira_vazia()
    {
        await using var down = f.Lab.Factory(f.Lab.Config(host: "banco-inexistente.invalid"));
        using var client = down.CreateClient();
        var (s, _, body, _) = await Invite(NewEmail(), null, null, client);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, s);
        Assert.DoesNotContain("agwi_", body);
        AssertSanitized(body);
        var (ls, _, lb, _) = await Send(Http.Get(Path, f.AdminToken), client);
        Assert.Equal(HttpStatusCode.ServiceUnavailable, ls);
        Assert.DoesNotContain("items", lb);
    }

    // ---------- autenticação, autorização, rate limit, logs ----------

    [LabFact]
    public async Task Sem_token_ou_sem_gateway_admin_401_e_403_sem_criar_nem_listar()
    {
        var before = await Count("SELECT count(*) FROM identity.invitations");
        var email = NewEmail();
        foreach (var token in new string?[] { null, "lixo", f.OtherAppToken, Forge.Token(d => d.Expires = DateTime.UtcNow.AddHours(-1)) })
        {
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Post(new { email }, token))).Status);
            Assert.Equal(HttpStatusCode.Unauthorized, (await Send(Http.Get(Path, token))).Status);
        }

        foreach (var token in new[] { f.OwnerToken, Forge.Token(groups: ["home-admin"]) })
        {
            var (s, _, body, _) = await Send(Post(new { email }, token));
            Assert.Equal(HttpStatusCode.Forbidden, s);
            Assert.DoesNotContain("agwi_", body);
            var (ls, _, lb, _) = await Send(Http.Get(Path, token));
            Assert.Equal(HttpStatusCode.Forbidden, ls);
            Assert.DoesNotContain("items", lb);
        }

        Assert.Equal(before, await Count("SELECT count(*) FROM identity.invitations"));
    }

    [LabFact]
    public async Task Rate_limiting_continua_valendo_cotas_de_escrita_e_leitura_separadas()
    {
        var clock = new ManualClock(new DateTimeOffset(2026, 10, 20, 12, 0, 0, TimeSpan.Zero));
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:WritePermitLimit"] = "2";
        cfg["AdminApi:RateLimiting:ReadPermitLimit"] = "2";
        await using var factory = f.Lab.Factory(cfg, s => { s.RemoveAll<TimeProvider>(); s.AddSingleton<TimeProvider>(clock); });
        using var client = factory.CreateClient();
        var token = Forge.Token(d => d.Claims["sub"] = "convites-limitado");
        Assert.Equal(HttpStatusCode.Created, (await Invite(NewEmail(), null, token, client)).Status);
        Assert.Equal(HttpStatusCode.Created, (await Invite(NewEmail(), null, token, client)).Status);
        var before = await Count("SELECT count(*) FROM identity.invitations");
        var (s3, j3, b3, r3) = await Invite(NewEmail(), null, token, client);
        Assert.Equal(HttpStatusCode.TooManyRequests, s3);
        Assert.Equal("urn:accessgateway:problem:rate-limit-exceeded", j3.GetProperty("type").GetString());
        Assert.True(r3.Headers.Contains("Retry-After"));
        Assert.DoesNotContain("agwi_", b3);
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.invitations")); // bloqueado: nada executado
        Assert.Equal(HttpStatusCode.OK, (await Send(Http.Get(Path, token), client)).Status); // leitura tem cota própria
        Assert.Equal(HttpStatusCode.OK, (await Send(Http.Get(Path, token), client)).Status);
        Assert.Equal(HttpStatusCode.TooManyRequests, (await Send(Http.Get(Path, token), client)).Status);
    }

    [LabFact]
    public async Task Logs_nao_levam_token_hash_email_ou_filtros()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var email = NewEmail();
        var (_, j, _, _) = await Invite(email, null, null, client);
        var token = j.GetProperty("token").GetString()!;
        await Invite(email, null, null, client); // 409
        await Invite("invalido-secreto", null, null, client); // 400
        await Send(Http.Get(Path + $"?email={Uri.EscapeDataString(email)}&status=Pending", f.AdminToken), client);
        await Send(Http.Get(Path + $"?email={Uri.EscapeDataString(email)}", f.OwnerToken), client); // 403
        string logs;
        lock (factory.Logs.Lines) logs = string.Join('\n', factory.Logs.Lines);
        Assert.Contains("admin-invitation-create", logs);
        Assert.Contains("admin-invitation-query", logs);
        foreach (var secret in new[] { token, token[5..], email, "invalido-secreto", Convert.ToHexString(SHA256.HashData(Raw(token))), Convert.ToBase64String(SHA256.HashData(Raw(token))), f.AdminToken, LabEnv.WritePassword })
            Assert.DoesNotContain(secret, logs, StringComparison.OrdinalIgnoreCase);
    }

    // ---------- privilégios ----------

    [LabFact]
    public async Task Privilegios_agw_api_nunca_le_o_hash_e_agw_api_ro_so_enxerga_a_visao()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var api = For("agw_api", LabEnv.WritePassword);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        await Invite(NewEmail());
        const string table = "identity.invitations", view = "identity.invitations_for_admin_read";
        Assert.Null(await Err(api, $"SELECT invitation_id, email, inviter_issuer, inviter_subject, created_at, expires_at, consumed_at, revoked_at FROM {table}"));
        foreach (var sql in new[] { $"SELECT token_hash FROM {table}", $"SELECT * FROM {table}", $"SELECT count(*) FROM {table} WHERE token_hash IS NOT NULL", $"UPDATE {table} SET revoked_at = now()", $"DELETE FROM {table}", $"TRUNCATE {table}",
                                    $"ALTER TABLE {table} DISABLE TRIGGER ALL", $"DROP TABLE {table}", $"SELECT * FROM {view}" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        Assert.Null(await Err(ro, $"SELECT * FROM {view}"));
        Assert.Equal(PostgresErrorCodes.UndefinedColumn, await Err(ro, $"SELECT token_hash FROM {view}"));
        foreach (var sql in new[] { $"SELECT * FROM {table}", $"SELECT email FROM {table}", $"INSERT INTO {table} (invitation_id) VALUES (gen_random_uuid())", $"UPDATE {table} SET revoked_at = now()", $"DELETE FROM {table}", $"UPDATE {view} SET email = 'x'" })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, sql));
        await Admin("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$");
        await using var c2 = new NpgsqlConnection(f.Lab.AdminConnection);
        await c2.OpenAsync();
        foreach (var role in new[] { "agw_worker", "agw_monitor", "agw_nobody" })
        foreach (var obj in new[] { table, view })
        {
            await using var cmd = new NpgsqlCommand($"SET ROLE {role}; SELECT count(*) FROM {obj}", c2);
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, (await Assert.ThrowsAsync<PostgresException>(() => cmd.ExecuteNonQueryAsync())).SqlState);
            await using var reset = new NpgsqlCommand("RESET ROLE", c2);
            await reset.ExecuteNonQueryAsync();
        }

        Assert.Equal(["INSERT"], await Strings("SELECT DISTINCT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_api' AND table_name = 'invitations' ORDER BY 1"));
        Assert.Equal(new[] { "created_at", "consumed_at", "email", "expires_at", "invitation_id", "inviter_issuer", "inviter_subject", "revoked_at" }.Order(), (await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_api' AND table_name = 'invitations' AND privilege_type = 'SELECT' ORDER BY 1")).Order()); // sem token_hash
        Assert.Empty(await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee IN ('agw_api_ro', 'agw_worker', 'agw_monitor', 'PUBLIC') AND table_name = 'invitations'"));
        Assert.Equal(["SELECT"], await Strings("SELECT privilege_type FROM information_schema.role_table_grants WHERE grantee = 'agw_api_ro' AND table_name = 'invitations_for_admin_read'"));
    }

    [LabFact]
    public async Task Convites_nao_criam_identidade_nem_operacao_de_provisionamento_nem_tocam_LDAP()
    {
        var ids = await Count("SELECT count(*) FROM identity.identities");
        var ops = await Count("SELECT count(*) FROM identity.provisioning_operations");
        Assert.Equal(HttpStatusCode.Created, (await Invite(NewEmail())).Status);
        Assert.Equal((ids, ops), (await Count("SELECT count(*) FROM identity.identities"), await Count("SELECT count(*) FROM identity.provisioning_operations")));
        var refs = typeof(AdminApiApp).Assembly.GetReferencedAssemblies().Select(a => a.Name!).ToArray();
        Assert.DoesNotContain(refs, n => n.Contains("Ldap", StringComparison.OrdinalIgnoreCase) || n.Contains("Lldap", StringComparison.OrdinalIgnoreCase)
            || n.Contains("Provisioning", StringComparison.OrdinalIgnoreCase) || n.Contains("Worker", StringComparison.OrdinalIgnoreCase));
    }

    [LabFact]
    public async Task Configuracao_invalida_de_convites_impede_a_API_de_iniciar_e_os_padroes_sao_1_72_168_5()
    {
        var d = new AdminApiOptions.InvitationOptions();
        Assert.Equal((1, 72, 168, 5), (d.MinValidityHours, d.DefaultValidityHours, d.MaxValidityHours, d.MaxPerEmailPerDay));
        foreach (var (key, value) in new[] { ("MinValidityHours", "0"), ("MaxValidityHours", "721"), ("DefaultValidityHours", "500"), ("DefaultValidityHours", "0"), ("MaxPerEmailPerDay", "0"), ("MaxPerEmailPerDay", "51"), ("MaxValidityHours", "x") })
        {
            var cfg = f.Lab.Config();
            cfg[$"AdminApi:Invitations:{key}"] = value;
            await using var factory = f.Lab.Factory(cfg);
            Assert.True(Record.Exception(() => factory.CreateClient()) is not null, $"{key}={value} deveria impedir a partida");
        }

        await Task.CompletedTask;
    }
}
