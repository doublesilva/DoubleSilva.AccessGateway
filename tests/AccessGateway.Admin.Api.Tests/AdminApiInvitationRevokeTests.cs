using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>T09.7.5 — POST /api/admin/invitations/{id}/revoke e a reemissão pelo endpoint de criação. Banco novo por classe.</summary>
[Collection("api-lab")]
public class AdminApiInvitationRevokeTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private const string Path = "/api/admin/invitations";

    private static int _seq = 3000;

    private static string NewEmail() => $"revoga{Interlocked.Increment(ref _seq)}.{Guid.NewGuid():N}"[..40] + "@example.test";

    private static async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Send(HttpClient c, HttpRequestMessage r)
    {
        var (s, b, res) = await Http.SendAsync(c, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Revoke(string id, string? token = null, HttpClient? client = null)
        => Send(client ?? f.Client, Http.Req(HttpMethod.Post, $"{Path}/{id}/revoke", token ?? f.AdminToken));

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Invite(string email, HttpClient? client = null)
    {
        var r = Http.Req(HttpMethod.Post, Path, f.AdminToken);
        r.Content = new StringContent(JsonSerializer.Serialize(new { email }), Encoding.UTF8, "application/json");
        return Send(client ?? f.Client, r);
    }

    private async Task<string> Text(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        return Convert.ToString(await cmd.ExecuteScalarAsync())!;
    }

    private async Task<long> Count(string sql) => long.Parse(await Text(sql));

    private async Task Admin(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<(Guid Id, string Token, string Email)> Issue(string? email = null)
    {
        email ??= NewEmail();
        var r = await Invite(email);
        Assert.Equal(HttpStatusCode.Created, r.Status);
        return (r.Json.GetProperty("invitationId").GetGuid(), r.Json.GetProperty("token").GetString()!, email);
    }

    /// <summary>Convite semeado pelo dono em estado arbitrário (o token não existe: só serve para os estados que a API não alcança).</summary>
    private async Task<Guid> Seed(string email, bool expired = false, bool consumed = false)
    {
        var id = Guid.NewGuid();
        var created = expired ? "now() - interval '3 days'" : "now()";
        var expires = expired ? "now() - interval '1 day'" : "now() + interval '1 day'";
        await Admin($"INSERT INTO identity.invitations (invitation_id, email, token_hash, inviter_issuer, inviter_subject, created_at, expires_at) VALUES ('{id}', '{email}', decode('{Convert.ToHexString(SHA256.HashData(Guid.NewGuid().ToByteArray()))}', 'hex'), 'https://i', 's', {created}, {expires})");
        if (consumed) await Admin($"UPDATE identity.invitations SET consumed_at = now() WHERE invitation_id = '{id}'"); // consumo sem identidade vinculada: só para o estado
        return id;
    }

    private Task<long> Confirmed(Guid id) => Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'RevokeInvitation' AND invitation_id = '{id}' AND confirmed_change AND result = 'Succeeded'");

    private Task<long> Attempts(Guid id, string result, string code) => Count($"SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'RevokeInvitation' AND invitation_id = '{id}' AND NOT confirmed_change AND result = '{result}' AND error_code = '{code}'");

    private static async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Accept(HttpClient c, string token, string username)
    {
        var r = new HttpRequestMessage(HttpMethod.Post, "/api/invitations/accept") { Content = new StringContent(JsonSerializer.Serialize(new { token, username, fullName = "Convidado Revogacao Silva", cpf = AdminApiCreateTests.Cpf() }), Encoding.UTF8, "application/json") };
        return await Send(c, r);
    }

    // ---------- revogação ----------

    [LabFact]
    public async Task Revoga_convite_pendente_preserva_o_historico_audita_na_mesma_transacao_e_invalida_o_token()
    {
        var (id, token, email) = await Issue();
        var r = await Revoke(id.ToString());
        Assert.Equal(HttpStatusCode.OK, r.Status);
        Assert.Equal(["changed", "invitationId", "revokedAt", "status"], r.Json.EnumerateObject().Select(p => p.Name).Order(StringComparer.Ordinal).ToArray());
        Assert.Equal((id, "Revoked", true), (r.Json.GetProperty("invitationId").GetGuid(), r.Json.GetProperty("status").GetString()!, r.Json.GetProperty("changed").GetBoolean()));
        Assert.Contains("no-store", r.Res.Headers.CacheControl!.ToString());
        foreach (var leak in new[] { token, token[5..], email, "token", "hash" }) Assert.DoesNotContain(leak, r.Body, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NOT NULL AND consumed_at IS NULL")); // histórico preservado
        Assert.Equal(0, await Count($"SELECT count(*) FROM identity.identities WHERE email = '{email}'")); // nada de identidade
        Assert.Equal(1, await Confirmed(id));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.admin_audit_events a JOIN identity.invitations v ON v.invitation_id = a.invitation_id WHERE a.operation = 'RevokeInvitation' AND a.confirmed_change AND a.occurred_at = v.revoked_at AND a.actor_issuer = '{LabEnv.Issuer}' AND a.actor_subject <> '' AND a.correlation_id <> '' AND a.person_id IS NULL AND a.invitation_id = '{id}'")); // mesma transação (mesmo now()), ator iss+sub
        var list = await Send(f.Client, Http.Get($"{Path}?email={Uri.EscapeDataString(email)}", f.AdminToken));
        Assert.Equal("Revoked", list.Json.GetProperty("items")[0].GetProperty("status").GetString());
        var accept = await Accept(f.Client, token, "revogado.aceita");
        Assert.Equal((HttpStatusCode.BadRequest, "urn:accessgateway:problem:invalid-invitation"), (accept.Status, accept.Json.GetProperty("type").GetString()!)); // o token revogado não aceita
        Assert.Equal(0, await Count("SELECT count(*) FROM identity.identities WHERE username = 'revogado.aceita'"));
    }

    [LabFact]
    public async Task Revogacao_repetida_nao_altera_nada_e_estados_incompativeis_tem_codigos_proprios()
    {
        var (id, _, _) = await Issue();
        var first = await Revoke(id.ToString());
        var at = await Text($"SELECT revoked_at FROM identity.invitations WHERE invitation_id = '{id}'");
        var again = await Revoke(id.ToString());
        Assert.Equal(HttpStatusCode.OK, again.Status);
        Assert.Equal((false, "Revoked"), (again.Json.GetProperty("changed").GetBoolean(), again.Json.GetProperty("status").GetString()!));
        Assert.Equal(first.Json.GetProperty("revokedAt").GetDateTimeOffset(), again.Json.GetProperty("revokedAt").GetDateTimeOffset());
        Assert.Equal(at, await Text($"SELECT revoked_at FROM identity.invitations WHERE invitation_id = '{id}'"));
        Assert.Equal((1L, 1L), (await Confirmed(id), await Attempts(id, "NoChanges", "AlreadyRevoked")));

        var expired = await Seed(NewEmail(), expired: true);
        var e = await Revoke(expired.ToString());
        Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:invitation-expired"), (e.Status, e.Json.GetProperty("type").GetString()!));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{expired}' AND revoked_at IS NULL"));
        Assert.Equal((0L, 1L), (await Confirmed(expired), await Attempts(expired, "Conflict", "InvitationExpired")));

        var consumed = await Seed(NewEmail(), consumed: true);
        var cr = await Revoke(consumed.ToString());
        Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:invitation-consumed"), (cr.Status, cr.Json.GetProperty("type").GetString()!));
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{consumed}' AND revoked_at IS NULL AND consumed_at IS NOT NULL")); // continua consumido, nunca reutilizável
        Assert.Equal((0L, 1L), (await Confirmed(consumed), await Attempts(consumed, "Conflict", "InvitationConsumed")));

        var missing = Guid.NewGuid();
        var n = await Revoke(missing.ToString());
        Assert.Equal((HttpStatusCode.NotFound, "urn:accessgateway:problem:not-found"), (n.Status, n.Json.GetProperty("type").GetString()!));
        Assert.Equal(1, await Attempts(missing, "NotFound", "NotFound"));
        foreach (var bad in new[] { "nao-e-guid", Guid.Empty.ToString(), "123" }) Assert.Equal(HttpStatusCode.BadRequest, (await Revoke(bad)).Status);
        foreach (var body in new[] { e.Body, cr.Body, n.Body }) Assert.DoesNotContain("agwi_", body);
    }

    // ---------- reemissão ----------

    [LabFact]
    public async Task Reemissao_depois_de_revogacao_ou_expiracao_gera_convite_token_e_validade_proprios()
    {
        var (id1, token1, email) = await Issue();
        var again = await Invite(email);
        Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:invitation-already-pending"), (again.Status, again.Json.GetProperty("type").GetString()!)); // enquanto pendente, não
        Assert.Equal(HttpStatusCode.OK, (await Revoke(id1.ToString())).Status);
        var (id2, token2, _) = await Issue(email);
        Assert.NotEqual(id1, id2);
        Assert.NotEqual(token1, token2);
        Assert.Equal(2, await Count($"SELECT count(DISTINCT token_hash) FROM identity.invitations WHERE email = '{email}'"));
        Assert.Equal(("Revoked", "Pending"), (await Text($"SELECT status FROM identity.invitations_for_admin_read WHERE invitation_id = '{id1}'"), await Text($"SELECT status FROM identity.invitations_for_admin_read WHERE invitation_id = '{id2}'")));
        // o token antigo continua inválido e o novo é aceito
        Assert.Equal(HttpStatusCode.BadRequest, (await Accept(f.Client, token1, "reemitido.antigo")).Status);
        Assert.Equal(HttpStatusCode.Created, (await Accept(f.Client, token2, "reemitido.novo")).Status);

        // reemissão após expiração
        var expiredEmail = NewEmail();
        await Seed(expiredEmail, expired: true);
        var (_, token3, _) = await Issue(expiredEmail);
        Assert.NotEmpty(token3);
        // identidade cadastrada: não reemite
        var withIdentity = await Invite(f.Lab_Email());
        Assert.Equal(HttpStatusCode.Conflict, withIdentity.Status);
    }

    [LabFact]
    public async Task O_limite_diario_de_criacao_continua_valendo_mesmo_com_revogacoes()
    {
        var email = NewEmail();
        for (var i = 0; i < 5; i++)
        {
            var (id, _, _) = await Issue(email);
            Assert.Equal(HttpStatusCode.OK, (await Revoke(id.ToString())).Status);
        }

        var sixth = await Invite(email);
        Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:invitation-limit-reached"), (sixth.Status, sixth.Json.GetProperty("type").GetString()!));
    }

    // ---------- concorrência ----------

    [LabFact]
    public async Task Dez_revogacoes_simultaneas_alteram_uma_vez_e_geram_um_unico_evento_confirmado()
    {
        var (id, _, _) = await Issue();
        var results = await Task.WhenAll(Enumerable.Range(0, 10).Select(_ => Task.Run(() => Revoke(id.ToString()))));
        Assert.All(results, x => Assert.Equal(HttpStatusCode.OK, x.Status));
        Assert.Equal(1, results.Count(x => x.Json.GetProperty("changed").GetBoolean()));
        Assert.Single(results.Select(x => x.Json.GetProperty("revokedAt").GetDateTimeOffset()).Distinct());
        Assert.Equal((1L, 9L), (await Confirmed(id), await Count($"SELECT count(*) FROM identity.admin_audit_events WHERE invitation_id = '{id}' AND result = 'NoChanges'")));
    }

    [LabFact]
    public async Task Revogacao_e_aceitacao_simultaneas_nunca_deixam_o_convite_consumido_e_revogado()
    {
        var revokedFirst = 0;
        var acceptedFirst = 0;
        for (var round = 0; round < 12; round++)
        {
            var (id, token, email) = await Issue();
            var user = $"corrida.r{Interlocked.Increment(ref _seq)}";
            var rv = Task.Run(() => Revoke(id.ToString()));
            var ac = Task.Run(() => Accept(f.Client, token, user));
            var (revoke, accept) = (await rv, await ac);
            var consumed = await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND consumed_at IS NOT NULL");
            var revoked = await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NOT NULL");
            Assert.Equal(1, consumed + revoked); // exatamente um desfecho
            if (consumed == 1)
            {
                acceptedFirst++;
                Assert.Equal(HttpStatusCode.Created, accept.Status);
                Assert.Equal((HttpStatusCode.Conflict, "urn:accessgateway:problem:invitation-consumed"), (revoke.Status, revoke.Json.GetProperty("type").GetString()!));
                Assert.Equal((0L, 1L), (await Confirmed(id), await Count($"SELECT count(*) FROM identity.identities WHERE email = '{email}'")));
            }
            else
            {
                revokedFirst++;
                Assert.Equal(HttpStatusCode.OK, revoke.Status);
                Assert.Equal(HttpStatusCode.BadRequest, accept.Status);
                Assert.Equal((1L, 0L), (await Confirmed(id), await Count($"SELECT count(*) FROM identity.identities WHERE email = '{email}'")));
            }
        }

        Assert.Equal(12, revokedFirst + acceptedFirst);
    }

    [LabFact]
    public async Task Revogacao_e_nova_emissao_simultaneas_mantem_no_maximo_um_convite_pendente_por_email()
    {
        for (var round = 0; round < 8; round++)
        {
            var (id, _, email) = await Issue();
            var rv = Task.Run(() => Revoke(id.ToString()));
            var nw = Task.Run(() => Invite(email));
            var (revoke, issue) = (await rv, await nw);
            Assert.Equal(HttpStatusCode.OK, revoke.Status);
            Assert.True(issue.Status is HttpStatusCode.Created or HttpStatusCode.Conflict, $"{issue.Status}");
            if (issue.Status == HttpStatusCode.Conflict) Assert.Equal("urn:accessgateway:problem:invitation-already-pending", issue.Json.GetProperty("type").GetString());
            Assert.True(await Count($"SELECT count(*) FROM identity.invitations_for_admin_read WHERE email = '{email}' AND status = 'Pending'") <= 1);
            Assert.Equal(issue.Status == HttpStatusCode.Created ? 1 : 0, await Count($"SELECT count(*) FROM identity.invitations_for_admin_read WHERE email = '{email}' AND status = 'Pending'"));
            Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NOT NULL"));
        }
    }

    [LabFact]
    public async Task Falha_na_auditoria_desfaz_a_revogacao_inteira()
    {
        var (id, token, _) = await Issue();
        await Admin("CREATE FUNCTION public.lab_fail_rev_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'falha de laboratorio na auditoria'; END $$; "
                    + "CREATE TRIGGER lab_fail_rev_audit BEFORE INSERT ON identity.admin_audit_events FOR EACH ROW WHEN (NEW.confirmed_change AND NEW.operation = 'RevokeInvitation') EXECUTE FUNCTION public.lab_fail_rev_audit()");
        try
        {
            var r = await Revoke(id.ToString());
            Assert.Equal(HttpStatusCode.ServiceUnavailable, r.Status);
            Assert.DoesNotContain("falha de laboratorio", r.Body);
            Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NULL AND consumed_at IS NULL")); // continua pendente
            Assert.Equal(0, await Confirmed(id));
        }
        finally
        {
            await Admin("DROP TRIGGER lab_fail_rev_audit ON identity.admin_audit_events; DROP FUNCTION public.lab_fail_rev_audit()");
        }

        Assert.Equal(HttpStatusCode.OK, (await Revoke(id.ToString())).Status);
        Assert.NotEmpty(token);
    }

    // ---------- segurança ----------

    [LabFact]
    public async Task Exige_JWT_valido_e_gateway_admin_e_nao_deixa_rastro_quando_recusado()
    {
        var (id, _, _) = await Issue();
        var before = await Count("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'RevokeInvitation'");
        Assert.Equal(HttpStatusCode.Unauthorized, (await Send(f.Client, Http.Req(HttpMethod.Post, $"{Path}/{id}/revoke", null))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Revoke(id.ToString(), "lixo.lixo.lixo")).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Revoke(id.ToString(), Forge.Unsigned())).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Revoke(id.ToString(), f.OtherAppToken)).Status); // audiência de outra API
        Assert.Equal(HttpStatusCode.Forbidden, (await Revoke(id.ToString(), f.OwnerToken)).Status); // sem gateway-admin
        foreach (var m in new[] { HttpMethod.Get, HttpMethod.Put, HttpMethod.Delete })
            Assert.True((int)(await Send(f.Client, Http.Req(m, $"{Path}/{id}/revoke", f.AdminToken))).Status is 404 or 405);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NULL"));
        Assert.Equal(before, await Count("SELECT count(*) FROM identity.admin_audit_events WHERE operation = 'RevokeInvitation'"));
    }

    [LabFact]
    public async Task O_limite_de_escrita_administrativo_vale_para_a_revogacao_antes_de_qualquer_banco()
    {
        var cfg = f.Lab.Config();
        cfg["AdminApi:RateLimiting:WritePermitLimit"] = "3";
        await using var factory = f.Lab.Factory(cfg);
        using var client = factory.CreateClient();
        var (id, _, _) = await Issue();
        for (var i = 0; i < 3; i++) Assert.Equal(HttpStatusCode.NotFound, (await Revoke(Guid.NewGuid().ToString(), client: client)).Status);
        var blocked = await Revoke(id.ToString(), client: client);
        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.Status);
        Assert.NotNull(blocked.Res.Headers.RetryAfter);
        Assert.Equal(1, await Count($"SELECT count(*) FROM identity.invitations WHERE invitation_id = '{id}' AND revoked_at IS NULL")); // a requisição bloqueada não chegou ao endpoint
    }

    [LabFact]
    public async Task Respostas_logs_e_auditoria_nao_levam_token_nem_hash()
    {
        await using var factory = f.Lab.Factory();
        using var client = factory.CreateClient();
        var (id, token, email) = await Issue();
        var bodies = new List<string> { (await Revoke(id.ToString(), client: client)).Body, (await Revoke(id.ToString(), client: client)).Body, (await Revoke(Guid.NewGuid().ToString(), client: client)).Body };
        var hash = Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(token[5..].Replace('-', '+').Replace('_', '/') + "="))).ToLowerInvariant();
        var logs = string.Join('\n', factory.Logs.Lines);
        var audit = await Text("SELECT coalesce(string_agg(row_to_json(a)::text, E'\\n'), '') FROM identity.admin_audit_events a");
        foreach (var secret in new[] { token, token[5..], hash, email })
        {
            foreach (var b in bodies) Assert.DoesNotContain(secret, b);
            Assert.DoesNotContain(secret, logs);
            Assert.DoesNotContain(secret, audit);
        }

        Assert.Contains("admin-invitation-revoke result=Revoked", logs);
        var read = await Send(f.Client, Http.Get(Path, f.AdminToken));
        Assert.DoesNotContain(token[5..], read.Body);
        Assert.DoesNotContain(hash, read.Body);
    }

    [LabFact]
    public async Task Privilegios_da_API_alteram_somente_revoked_at_e_o_gatilho_impede_desfazer_ou_revogar_consumido()
    {
        NpgsqlDataSource For(string role, string pw) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(f.Lab.AdminConnection) { Username = role, Password = pw }.ConnectionString);
        await using var api = For("agw_api", LabEnv.WritePassword);
        await using var ro = For("agw_api_ro", LabEnv.RolePassword);
        await using var invite = For("agw_invite", LabEnv.InvitePassword);
        static async Task<string?> Err(NpgsqlDataSource ds, string sql)
        {
            await using var cmd = ds.CreateCommand(sql);
            try { await cmd.ExecuteNonQueryAsync(); return null; } catch (PostgresException e) { return e.SqlState; }
        }

        Assert.Null(await Err(api, "UPDATE identity.invitations SET revoked_at = revoked_at WHERE false"));
        foreach (var sql in new[]
                 {
                     "UPDATE identity.invitations SET consumed_at = now() WHERE false", "UPDATE identity.invitations SET consumed_person_id = gen_random_uuid() WHERE false", "UPDATE identity.invitations SET token_hash = token_hash WHERE false",
                     "UPDATE identity.invitations SET email = email WHERE false", "UPDATE identity.invitations SET expires_at = expires_at WHERE false", "UPDATE identity.invitations SET created_at = created_at WHERE false",
                     "SELECT token_hash FROM identity.invitations", "DELETE FROM identity.invitations", "TRUNCATE identity.invitations", "ALTER TABLE identity.invitations DISABLE TRIGGER ALL",
                 })
            Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, sql));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(ro, "UPDATE identity.invitations SET revoked_at = now() WHERE false"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(invite, "UPDATE identity.invitations SET revoked_at = now() WHERE false")); // a aceitação pública não revoga
        Assert.Equal(["revoked_at"], (await Strings("SELECT column_name FROM information_schema.column_privileges WHERE grantee = 'agw_api' AND table_name = 'invitations' AND privilege_type = 'UPDATE' ORDER BY 1")));

        // gatilho (vale até para o dono): não desfaz a revogação, não revoga o consumido, não consome o revogado
        var (id, _, _) = await Issue();
        Assert.Equal(HttpStatusCode.OK, (await Revoke(id.ToString())).Status);
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, $"UPDATE identity.invitations SET revoked_at = NULL WHERE invitation_id = '{id}'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, $"UPDATE identity.invitations SET revoked_at = now() + interval '1 hour' WHERE invitation_id = '{id}'"));
        var consumed = await Seed(NewEmail(), consumed: true);
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(api, $"UPDATE identity.invitations SET revoked_at = now() WHERE invitation_id = '{consumed}'"));
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, await Err(invite, $"UPDATE identity.invitations SET consumed_at = now() WHERE invitation_id = '{id}'"));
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
}

internal static class RevokeTestExtensions
{
    /// <summary>E-mail de uma identidade já cadastrada na semeadura do laboratório.</summary>
    public static string Lab_Email(this CreateFixture _) => "maria.souza@example.test";
}
