using System.Net;
using System.Text;
using System.Text.Json;
using AccessGateway.Identity;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace AccessGateway.Admin.Api.Tests;

/// <summary>
/// T09.10.8 — perfil compartilhado do usuário autenticado: GET /api/me e PUT /api/me/cpf. Cobre autenticação (audience/tipo/assinatura/emissor), autorização por cliente e por atributo,
/// proteção do CPF (cifrado, nunca em log/URL/resposta indevida), isolamento entre pessoas e o recurso desligado por padrão. Banco novo por classe; tokens assinados com a chave do JWKS do Authelia descartável.
/// </summary>
[Collection("api-lab")]
public class AdminApiProfileTests(CreateFixture f) : IClassFixture<CreateFixture>
{
    private static string Sub() => $"sub-profile-{Guid.NewGuid():N}";

    private static string Token(string sub, string client = LabEnv.ProfilePortalClient, string aud = LabEnv.ProfileAudience, string typ = "at+jwt", Action<SecurityTokenDescriptor>? more = null)
        => Forge.Token(d =>
        {
            d.Audience = aud;
            d.Claims["sub"] = sub;
            d.Claims.Remove("groups");
            if (client.Length > 0) d.Claims["client_id"] = client; else d.Claims.Remove("client_id");
            more?.Invoke(d);
        }, typ: typ);

    private async Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Call(HttpMethod m, string path, string? token, object? body = null, HttpClient? client = null)
    {
        var r = Http.Req(m, path, token);
        if (body is not null) r.Content = new StringContent(body as string ?? JsonSerializer.Serialize(body), Encoding.UTF8, "application/json");
        var (s, b, res) = await Http.SendAsync(client ?? f.Client, r);
        return (s, b.Length > 0 && b[0] == '{' ? JsonDocument.Parse(b).RootElement.Clone() : default, b, res);
    }

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> Me(string? token) => Call(HttpMethod.Get, "/api/me", token);

    private Task<(HttpStatusCode Status, JsonElement Json, string Body, HttpResponseMessage Res)> PutCpf(string? token, string cpf) => Call(HttpMethod.Put, "/api/me/cpf", token, new { cpf });

    private static string Cpf() => AdminApiCreateTests.Cpf();

    private async Task<(byte[] Ciphertext, string KeyId, byte[] Hmac)?> Stored(string sub)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand("SELECT cpf_ciphertext, cpf_key_id, cpf_hmac FROM identity.user_profiles WHERE issuer = @i AND subject = @s", c);
        cmd.Parameters.AddWithValue("i", LabEnv.Issuer);
        cmd.Parameters.AddWithValue("s", sub);
        await using var r = await cmd.ExecuteReaderAsync();
        return await r.ReadAsync() ? (r.GetFieldValue<byte[]>(0), r.GetString(1), r.GetFieldValue<byte[]>(2)) : null;
    }

    private async Task<List<string>> Strings(string sql)
    {
        await using var c = new NpgsqlConnection(f.Lab.AdminConnection);
        await c.OpenAsync();
        await using var cmd = new NpgsqlCommand(sql, c);
        await using var r = await cmd.ExecuteReaderAsync();
        var list = new List<string>();
        while (await r.ReadAsync()) list.Add(r.GetString(0));
        return list;
    }

    // ---------- cadastro e consulta do próprio CPF ----------

    [LabFact]
    public async Task Usuario_autenticado_cadastra_e_consulta_o_proprio_cpf_que_fica_cifrado_e_amarrado_ao_issuer_e_subject()
    {
        var sub = Sub();
        var cpf = Cpf();
        var before = await Me(Token(sub));
        Assert.Equal(HttpStatusCode.OK, before.Status);
        Assert.False(before.Json.GetProperty("cpfRegistered").GetBoolean());
        Assert.False(before.Json.TryGetProperty("cpf", out _));
        Assert.Equal((LabEnv.Issuer, sub), (before.Json.GetProperty("issuer").GetString(), before.Json.GetProperty("subject").GetString()));

        var put = await PutCpf(Token(sub), cpf);
        Assert.Equal(HttpStatusCode.Created, put.Status);
        Assert.True(put.Json.GetProperty("cpfRegistered").GetBoolean());
        Assert.DoesNotContain(cpf, put.Body); // a resposta do cadastro nem repete o CPF

        var after = await Me(Token(sub));
        Assert.Equal(HttpStatusCode.OK, after.Status);
        Assert.Equal(cpf, after.Json.GetProperty("cpf").GetString()); // 11 dígitos, formato canônico
        Assert.True(after.Json.GetProperty("cpfRegistered").GetBoolean());
        Assert.Equal("no-store, no-cache, max-age=0", after.Res.Headers.CacheControl?.ToString());
        Assert.Contains("Authorization", after.Res.Headers.Vary);

        // no banco: cifrado (não contém os dígitos), HMAC de unicidade, e só decifra para ESTE emissor+subject
        var stored = await Stored(sub);
        Assert.NotNull(stored);
        Assert.DoesNotContain(cpf, Encoding.ASCII.GetString(stored.Value.Ciphertext));
        Assert.Equal(cpf, f.Lab.Protector.Recover(stored.Value.Ciphertext, stored.Value.KeyId, ProfileSubjectId.For(LabEnv.Issuer, sub)).Digits);
        Assert.ThrowsAny<Exception>(() => f.Lab.Protector.Recover(stored.Value.Ciphertext, stored.Value.KeyId, ProfileSubjectId.For(LabEnv.Issuer, Sub()))); // copiar o cifrado para outro perfil não decifra
        Assert.Equal(f.Lab.Protector.ComputeUniquenessId(Identity.Cpf.Create(cpf).Value), stored.Value.Hmac);
    }

    [LabFact]
    public async Task Cadastro_e_idempotente_para_o_mesmo_cpf_e_recusa_trocar_ou_usar_cpf_de_outra_pessoa()
    {
        var sub = Sub();
        var cpf = Cpf();
        Assert.Equal(HttpStatusCode.Created, (await PutCpf(Token(sub), cpf)).Status);
        Assert.Equal(HttpStatusCode.OK, (await PutCpf(Token(sub), cpf)).Status); // repetir não muda nada
        Assert.Equal(HttpStatusCode.OK, (await PutCpf(Token(sub), Identity.Cpf.Create(cpf).Value.Digits.Insert(3, ".").Insert(7, ".").Insert(11, "-"))).Status); // pontuado é o mesmo CPF

        var other = await PutCpf(Token(sub), Cpf());
        Assert.Equal(HttpStatusCode.Conflict, other.Status);
        Assert.Equal("urn:accessgateway:problem:cpf-already-registered", other.Json.GetProperty("type").GetString());
        Assert.Equal(cpf, (await Me(Token(sub))).Json.GetProperty("cpf").GetString()); // o original permanece

        var thief = await PutCpf(Token(Sub()), cpf); // outra pessoa tenta o mesmo CPF
        Assert.Equal(HttpStatusCode.Conflict, thief.Status);
        Assert.Equal("urn:accessgateway:problem:cpf-in-use", thief.Json.GetProperty("type").GetString());
        Assert.DoesNotContain(cpf, thief.Body);
        Assert.Equal(1, (await Strings($"SELECT count(*)::text FROM identity.user_profiles WHERE cpf_hmac = decode('{Convert.ToHexString(f.Lab.Protector.ComputeUniquenessId(Identity.Cpf.Create(cpf).Value))}', 'hex')")).Select(int.Parse).Single());
    }

    [LabFact]
    public async Task Cpf_de_identidade_cadastrada_pelo_administrador_nao_pode_ser_reivindicado_por_outro_subject()
    {
        var thief = await PutCpf(Token(Sub()), ApiLab.SeededCpf); // CPF da identidade semeada (Maria), sem vínculo OIDC com este subject
        Assert.Equal(HttpStatusCode.Conflict, thief.Status);
        Assert.Equal("urn:accessgateway:problem:cpf-in-use", thief.Json.GetProperty("type").GetString());
    }

    [LabFact]
    public async Task Cada_pessoa_so_enxerga_o_proprio_perfil()
    {
        var (a, b) = (Sub(), Sub());
        var (cpfA, cpfB) = (Cpf(), Cpf());
        await PutCpf(Token(a), cpfA);
        await PutCpf(Token(b), cpfB);
        Assert.Equal(cpfA, (await Me(Token(a))).Json.GetProperty("cpf").GetString());
        Assert.Equal(cpfB, (await Me(Token(b))).Json.GetProperty("cpf").GetString());
        Assert.False((await Me(Token(Sub()))).Json.GetProperty("cpfRegistered").GetBoolean()); // quem não cadastrou não vê o de ninguém

        // nada na requisição escolhe outra pessoa: parâmetros, caminhos de terceiros e campos extras são recusados
        foreach (var q in new[] { $"?sub={a}", $"?subject={a}", "?personId=" + Guid.NewGuid(), "?cpf=" + cpfA, "?email=x@example.test" })
            Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Get, "/api/me" + q, Token(b))).Status);
        foreach (var path in new[] { $"/api/me/{a}", $"/api/users/{a}", $"/api/me/cpf/{a}", "/api/me/cpf" })
            Assert.NotEqual(HttpStatusCode.OK, (await Call(HttpMethod.Get, path, Token(b))).Status);
        foreach (var extra in new object[] { new { cpf = Cpf(), subject = a }, new { cpf = Cpf(), personId = Guid.NewGuid() }, new { cpf = Cpf(), issuer = LabEnv.Issuer }, new { email = "x@example.test" } })
            Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, "/api/me/cpf", Token(b), extra)).Status);
        Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, "/api/me/cpf?cpf=" + Cpf(), Token(b), new { cpf = Cpf() })).Status); // CPF nunca na URL
        Assert.False((await Me(Token(b))).Json.GetProperty("cpf").GetString() != cpfB); // b continua com o dele
    }

    [LabFact]
    public async Task Validacao_do_cpf_nao_ecoa_o_valor_e_corpo_invalido_e_recusado()
    {
        var token = Token(Sub());
        foreach (var bad in new[] { "123.456.789-00", "11111111111", "123", "abc", "5299822472a", "529.982.247-250" })
        {
            var r = await PutCpf(token, bad);
            Assert.Equal(HttpStatusCode.BadRequest, r.Status);
            Assert.Equal("urn:accessgateway:problem:validation", r.Json.GetProperty("type").GetString());
            Assert.DoesNotContain(bad, r.Body);
        }

        foreach (var body in new object[] { "not-json", "[]", "{\"cpf\": 52998224725}", "{\"cpf\": null}", "{}", new string('x', 6000) })
            Assert.Equal(HttpStatusCode.BadRequest, (await Call(HttpMethod.Put, "/api/me/cpf", token, body)).Status);
        Assert.Null(await Stored("inexistente"));
    }

    // ---------- autorização por cliente e por atributo ----------

    [LabFact]
    public async Task Cliente_so_com_leitura_recebe_o_cpf_mas_nao_cadastra()
    {
        var sub = Sub();
        var cpf = Cpf();
        await PutCpf(Token(sub), cpf);
        var read = await Me(Token(sub, LabEnv.ProfileCpfClient));
        Assert.Equal(HttpStatusCode.OK, read.Status);
        Assert.Equal(cpf, read.Json.GetProperty("cpf").GetString());
        var write = await PutCpf(Token(Sub(), LabEnv.ProfileCpfClient), Cpf());
        Assert.Equal(HttpStatusCode.Forbidden, write.Status);
        Assert.Equal("urn:accessgateway:problem:forbidden-attribute", write.Json.GetProperty("type").GetString());
    }

    [LabFact]
    public async Task Cliente_sem_o_atributo_cpf_nunca_recebe_o_campo_nem_a_informacao_de_que_ele_existe()
    {
        var sub = Sub();
        var cpf = Cpf();
        await PutCpf(Token(sub), cpf);
        var basic = await Me(Token(sub, LabEnv.ProfileBasicClient));
        Assert.Equal(HttpStatusCode.OK, basic.Status);
        Assert.Equal(["issuer", "subject"], basic.Json.EnumerateObject().Select(p => p.Name).OrderBy(x => x).ToArray());
        Assert.DoesNotContain(cpf, basic.Body);
        Assert.Equal(HttpStatusCode.Forbidden, (await PutCpf(Token(Sub(), LabEnv.ProfileBasicClient), Cpf())).Status);
    }

    [LabFact]
    public async Task Cliente_nao_listado_ou_sem_identificacao_de_cliente_e_negado()
    {
        var sub = Sub();
        await PutCpf(Token(sub), Cpf());
        Assert.Equal(HttpStatusCode.Forbidden, (await Me(Token(sub, LabEnv.OtherConsumerClient))).Status); // mesmo token válido, cliente fora da lista
        Assert.Equal(HttpStatusCode.Forbidden, (await Me(Token(sub, ""))).Status); // sem client_id nem azp
        Assert.Equal(HttpStatusCode.Forbidden, (await PutCpf(Token(sub, LabEnv.OtherConsumerClient), Cpf())).Status);
        Assert.Equal(HttpStatusCode.OK, (await Me(Token(sub, "", more: d => d.Claims["azp"] = LabEnv.ProfileCpfClient))).Status); // azp é aceito na falta de client_id
        Assert.Equal(HttpStatusCode.Forbidden, (await Me(Token(sub, "", more: d => d.Claims["azp"] = "desconhecido"))).Status);
    }

    // ---------- autenticação: audience, tipo, assinatura, emissor, expiração ----------

    [LabFact]
    public async Task Token_de_outra_audience_ou_de_outro_tipo_nunca_e_reaproveitado()
    {
        var sub = Sub();
        foreach (var aud in new[] { LabEnv.Audience, LabEnv.AuthzAudience, LabEnv.OtherAudience })
            Assert.Equal(HttpStatusCode.Unauthorized, (await Me(Token(sub, aud: aud))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await PutCpf(Token(sub, aud: LabEnv.AuthzAudience), Cpf())).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(Token(sub, typ: "JWT"))).Status); // id_token / tipo diferente de at+jwt
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(Token(sub, more: d => d.Issuer = "https://outro-emissor.example.test"))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(Token(sub, more: d => { d.IssuedAt = DateTime.UtcNow.AddHours(-2); d.NotBefore = DateTime.UtcNow.AddHours(-2); d.Expires = DateTime.UtcNow.AddHours(-1); }))).Status);
        using var foreign = System.Security.Cryptography.RSA.Create(3072);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(Forge.Token(d => { d.Audience = LabEnv.ProfileAudience; d.Claims["sub"] = sub; d.Claims["client_id"] = LabEnv.ProfilePortalClient; }, foreign))).Status); // assinatura de chave desconhecida
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(Forge.Unsigned())).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(null)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me("lixo")).Status);
    }

    [LabFact]
    public async Task Token_de_perfil_nao_serve_nas_outras_apis_e_o_inverso()
    {
        var sub = Sub();
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(HttpMethod.Get, "/api/admin/users", Token(sub, more: d => d.Claims["groups"] = new[] { "gateway-admin" }))).Status); // audience de perfil não administra
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(HttpMethod.Get, $"/api/authorization/me/applications/qualquer", Token(sub))).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Me(f.AdminToken)).Status); // token administrativo real do Authelia não abre o perfil
    }

    // ---------- proteção de dados ----------

    [LabFact]
    public async Task Logs_nao_contem_cpf_token_emissor_ou_subject()
    {
        var sub = Sub();
        var cpf = Cpf();
        var token = Token(sub);
        await PutCpf(token, cpf);
        await PutCpf(token, Cpf()); // 409
        await PutCpf(token, "123.456.789-00"); // 400
        await Me(token);
        await Me(Token(sub, aud: LabEnv.Audience)); // 401
        string[] lines;
        lock (f.Factory.Logs.Lines) lines = f.Factory.Logs.Lines.ToArray();
        Assert.Contains(lines, l => l.Contains("profile-cpf") || l.Contains("profile-read"));
        foreach (var secret in new[] { cpf, sub, token, token.Split('.')[1], "123.456.789-00", "12345678900" })
            Assert.DoesNotContain(lines, l => l.Contains(secret));
    }

    [LabFact]
    public async Task Privilegios_no_banco_so_o_papel_da_api_le_e_insere_perfis_e_ninguem_altera()
    {
        Assert.Equal(["agw_api"], await Strings("SELECT r.rolname FROM pg_roles r WHERE r.rolname LIKE 'agw\\_%' AND has_table_privilege(r.rolname, 'identity.user_profiles', 'SELECT') ORDER BY 1"));
        Assert.Equal(["agw_api"], await Strings("SELECT r.rolname FROM pg_roles r WHERE r.rolname LIKE 'agw\\_%' AND has_table_privilege(r.rolname, 'identity.user_profiles', 'INSERT') ORDER BY 1"));
        Assert.Empty(await Strings("SELECT r.rolname FROM pg_roles r WHERE r.rolname LIKE 'agw\\_%' AND has_table_privilege(r.rolname, 'identity.user_profiles', 'UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') ORDER BY 1"));
        Assert.Empty(await Strings("SELECT grantee FROM information_schema.role_table_grants WHERE grantee = 'PUBLIC' AND table_schema = 'identity' AND table_name = 'user_profiles'"));
        Assert.Empty(await Strings("SELECT r.rolname FROM pg_roles r WHERE r.rolname LIKE 'agw\\_%' AND has_any_column_privilege(r.rolname, 'identity.user_profiles', 'UPDATE') ORDER BY 1"));
    }

    // ---------- recurso desligado por padrão ----------

    [LabFact]
    public async Task Sem_clientes_configurados_o_recurso_esta_desligado_e_o_restante_da_api_continua_igual()
    {
        var config = f.Lab.Config();
        foreach (var k in config.Keys.Where(k => k.StartsWith("AdminApi:Profile:", StringComparison.Ordinal)).ToList()) config.Remove(k);
        await using var factory = f.Lab.Factory(config);
        using var client = factory.CreateClient();
        var sub = Sub();
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(HttpMethod.Get, "/api/me", Token(sub), client: client)).Status); // token válido, mas nenhum cliente liberado
        Assert.Equal(HttpStatusCode.Forbidden, (await Call(HttpMethod.Put, "/api/me/cpf", Token(sub), new { cpf = Cpf() }, client)).Status);
        Assert.Equal(HttpStatusCode.Unauthorized, (await Call(HttpMethod.Get, "/api/me", null, client: client)).Status);
        Assert.Equal(HttpStatusCode.OK, (await Call(HttpMethod.Get, "/api/admin/users?pageSize=1", f.AdminToken, client: client)).Status); // administração intacta
        Assert.Equal(HttpStatusCode.OK, (await Call(HttpMethod.Get, "/health", null, client: client)).Status);
    }

    [LabFact]
    public async Task Configuracao_invalida_do_perfil_impede_a_partida()
    {
        foreach (var (key, value) in new (string, string)[]
                 {
                     ("AdminApi:Profile:Audience", LabEnv.Audience), // igual à administrativa
                     ("AdminApi:Profile:Audience", LabEnv.AuthzAudience), // igual à de autorização
                     ("AdminApi:Profile:Clients:0:ClientId", "id inválido!"),
                     ("AdminApi:Profile:Clients:1:ClientId", LabEnv.ProfilePortalClient), // repetido
                     ("AdminApi:Profile:Clients:0:Attributes:0", "tudo"), // atributo desconhecido
                     ("AdminApi:Profile:Clients:1:Attributes:0", "cpf:write"), // escrita sem leitura (o cliente 1 passa a ter só cpf:write)
                 })
        {
            var config = f.Lab.Config();
            config[key] = value;
            await using var factory = f.Lab.Factory(config);
            Assert.ThrowsAny<Exception>(() => factory.CreateClient()); // ValidateOnStart: o processo nem escuta
        }
    }
}
