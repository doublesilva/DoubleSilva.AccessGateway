using LldapDotnetSpike.Client;

namespace LldapDotnetSpike;

/// <summary>Comportamento operacional medido com a conta gateway-api no perfil lldap_admin (o único que atende a escrita; ver a matriz).</summary>
internal sealed class Operational(Lab lab)
{
    private LldapGraphQlClient _gql = null!;
    private LldapDirectory _dir = null!;
    private LldapLdapClient _ldap = null!;

    public async Task RunAsync()
    {
        await lab.SetProfileAsync("lldap_admin");
        _gql = lab.NewGatewayGql();
        _dir = new LldapDirectory(_gql);
        _ldap = lab.NewGatewayLdap();
        await _gql.LoginAsync();
        Out.Line();
        Out.Line("== Autenticação e token ==");
        Out.Check("token JWT tem validade finita", _gql.LastTokenLifetimeSeconds is > 0, $"{_gql.LastTokenLifetimeSeconds} s");
        using (var bad = new LldapGraphQlClient(lab.Options, Lab.Gateway, () => "senha-errada-lab"))
        {
            var e = await Catch(() => bad.LoginAsync());
            Out.Check("login com senha errada → Unauthenticated", e?.Kind == LldapErrorKind.Unauthenticated, e?.Message ?? "sem erro");
        }

        await Conflicts();
        await Repeats();
        await Concurrency();
        await ListAttributes();
        await Schema();
        await Passwords();
        await IdentityStability();
        await Groups();
        _gql.Dispose();
    }

    private static async Task<LldapException?> Catch(Func<Task> act)
    {
        try
        {
            await act();
            return null;
        }
        catch (LldapException e)
        {
            return e;
        }
    }

    private async Task<bool> Expect(string name, LldapErrorKind kind, Func<Task> act)
    {
        var e = await Catch(act);
        var ok = e?.Kind == kind;
        Out.Check(name, ok, e is null ? "NÃO falhou" : $"{e.Kind}: {Short(e.Message)}");
        return ok;
    }

    private static string Short(string s) => (s.Length > 150 ? s[..150] + "…" : s).Replace("\n", " ");

    private async Task Conflicts()
    {
        Out.Line();
        Out.Line("== Conflitos de username e e-mail ==");
        await _dir.CreateUserAsync("ops-a", "ops-a@lab.test", "Ops A");
        await Expect("createUser com username repetido → Conflict", LldapErrorKind.Conflict, () => _dir.CreateUserAsync("ops-a", "outro1@lab.test", "x"));
        await Expect("createUser com username em outra caixa → Conflict", LldapErrorKind.Conflict, () => _dir.CreateUserAsync("OPS-A", "outro2@lab.test", "x"));
        await Expect("createUser com e-mail repetido (outra caixa) → Conflict", LldapErrorKind.Conflict, () => _dir.CreateUserAsync("ops-b", "OPS-A@LAB.TEST", "x"));
        var badMail = await Catch(() => _dir.CreateUserAsync("ops-bad", "isto-nao-e-email", "x"));
        Out.Check("LLDAP não valida o formato do e-mail (aceita 'isto-nao-e-email') — validação é do cliente", badMail is null, badMail is null ? "aceito" : badMail.Message);
        await Expect("usuário da criação com conflito não existe (sem criação parcial)", LldapErrorKind.NotFound, () => _dir.GetUserAsync("ops-b"));
        await _dir.CreateUserAsync("ops-c", "ops-c@lab.test", "Ops C");
        await Expect("updateUser para e-mail de outro usuário → Conflict", LldapErrorKind.Conflict, () => _dir.UpdateUserAsync("ops-c", email: "ops-a@lab.test"));
        Out.Check("e-mail inalterado após o conflito", (await _dir.GetUserAsync("ops-c")).Email == "ops-c@lab.test");
        await Expect("updateUser de usuário inexistente → NotFound", LldapErrorKind.NotFound, () => _dir.UpdateUserAsync("nao-existe", displayName: "x"));
        // Formato do username: o LLDAP não valida; quem valida é o AccessGateway.
        var weird = await Catch(() => _dir.CreateUserAsync("com espaço", "espaco@lab.test", "x"));
        Out.Check("LLDAP não valida o formato do username (aceita espaço) — validação é do cliente", weird is null, weird is null ? "aceito" : weird.Message);
    }

    private async Task Repeats()
    {
        Out.Line();
        Out.Line("== Operações repetidas ==");
        var gid = await _dir.CreateGroupAsync("rep-g");
        await _dir.CreateUserAsync("rep-u", "rep-u@lab.test", "Rep");
        await _dir.AddToGroupAsync("rep-u", gid);
        await Expect("addUserToGroup repetido → Conflict (não idempotente; o cliente deve tratar)", LldapErrorKind.Conflict, () => _dir.AddToGroupAsync("rep-u", gid));
        await _dir.RemoveFromGroupAsync("rep-u", gid);
        await Expect("removeUserFromGroup repetido → NotFound (não idempotente)", LldapErrorKind.NotFound, () => _dir.RemoveFromGroupAsync("rep-u", gid));
        await Expect("createGroup repetido → Conflict", LldapErrorKind.Conflict, () => _dir.CreateGroupAsync("rep-g"));
        await _dir.UpdateUserAsync("rep-u", displayName: "Rep 2");
        Out.Check("updateUser com os mesmos valores é idempotente", await Catch(() => _dir.UpdateUserAsync("rep-u", displayName: "Rep 2")) is null);
        await _dir.DeleteUserAsync("rep-u");
        await Expect("deleteUser repetido → NotFound", LldapErrorKind.NotFound, () => _dir.DeleteUserAsync("rep-u"));
        await Expect("user() inexistente → NotFound", LldapErrorKind.NotFound, () => _dir.GetUserAsync("rep-u"));
        await Expect("deleteGroup inexistente → NotFound", LldapErrorKind.NotFound, () => _dir.DeleteGroupAsync(999999));
    }

    private async Task Concurrency()
    {
        Out.Line();
        Out.Line("== Concorrência (16 chamadas simultâneas) ==");
        var same = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Catch(() => _dir.CreateUserAsync("race-u", "race-u@lab.test", "Race"))));
        Out.Check("16× createUser mesmo username → exatamente 1 criado, 15 Conflict",
            same.Count(e => e is null) == 1 && same.Count(e => e?.Kind == LldapErrorKind.Conflict) == 15,
            Summ(same));

        var email = await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Catch(() => _dir.CreateUserAsync($"race-m{i}", "race-m@lab.test", "Race"))));
        Out.Check("16× createUser usernames distintos, mesmo e-mail → 1 criado", email.Count(e => e is null) == 1, Summ(email));

        var distinct = await Task.WhenAll(Enumerable.Range(0, 16).Select(i => Catch(() => _dir.CreateUserAsync($"race-d{i}", $"race-d{i}@lab.test", "Race"))));
        Out.Check("16× createUser distintos → todos criados (sem 'database is locked')", distinct.All(e => e is null), Summ(distinct));

        // Atualização parcial: campos disjuntos não se atropelam.
        await Task.WhenAll(
            _dir.UpdateUserAsync("race-u", displayName: "Nome Novo"),
            _dir.UpdateUserAsync("race-u", email: "race-u-2@lab.test"),
            _dir.UpdateUserAsync("race-u", insertAttributes: new Dictionary<string, string[]> { ["cpf"] = ["33333333333"] }),
            _dir.UpdateUserAsync("race-u", insertAttributes: new Dictionary<string, string[]> { ["phone"] = ["+5551999990001"] }));
        var u = await _dir.GetUserAsync("race-u");
        Out.Check("4 updateUser parciais simultâneos em campos disjuntos → todos preservados",
            u.DisplayName == "Nome Novo" && u.Email == "race-u-2@lab.test" && u.Attributes.GetValueOrDefault("cpf")?[0] == "33333333333" && u.Attributes.GetValueOrDefault("phone")?[0] == "+5551999990001");

        // Lista: leitura-modificação-escrita sem versão ⇒ o último escritor vence.
        await _dir.UpdateUserAsync("race-u", insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = ["a"] });
        var readA = (await _dir.GetUserAsync("race-u")).Attributes["roles-app"].ToList();
        var readB = (await _dir.GetUserAsync("race-u")).Attributes["roles-app"].ToList();
        await _dir.UpdateUserAsync("race-u", insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = [.. readA, "b"] });
        await _dir.UpdateUserAsync("race-u", insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = [.. readB, "c"] });
        var finalRoles = (await _dir.GetUserAsync("race-u")).Attributes["roles-app"];
        Out.Check("lista de roles: dois leitores/escritores → LOST UPDATE confirmado (último escritor vence, 'b' perdido)",
            finalRoles.SequenceEqual(["a", "c"]), $"final=[{string.Join(",", finalRoles)}]");
        Out.Info("Consequência: alterações de roles (listas) precisam ser serializadas pelo AccessGateway (trava por usuário / fonte da verdade no PostgreSQL).");

        var gid = await _dir.CreateGroupAsync("race-g");
        var adds = await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => Catch(() => _dir.AddToGroupAsync("race-u", gid))));
        Out.Check("16× addUserToGroup mesmo par → 1 aceito, 15 Conflict", adds.Count(e => e is null) == 1 && adds.Count(e => e?.Kind == LldapErrorKind.Conflict) == 15, Summ(adds));
    }

    private static string Summ(LldapException?[] r)
        => $"ok={r.Count(e => e is null)}; " + string.Join("; ", r.Where(e => e is not null).GroupBy(e => e!.Kind).Select(g => $"{g.Key}={g.Count()}"));

    private async Task ListAttributes()
    {
        Out.Line();
        Out.Line("== Atributos de lista e remoção ==");
        await _dir.CreateUserAsync("lst-u", "lst-u@lab.test", "Lista", new Dictionary<string, string[]> { ["roles-app"] = ["a", "b", "c"], ["cpf"] = ["44444444444"] });
        var u = await _dir.GetUserAsync("lst-u");
        Out.Check("criação com atributo de lista grava os 3 valores", u.Attributes["roles-app"].OrderBy(x => x).SequenceEqual(["a", "b", "c"]), string.Join(",", u.Attributes["roles-app"]));
        await _dir.UpdateUserAsync("lst-u", insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = ["a", "c"] });
        Out.Check("insertAttributes SUBSTITUI a lista inteira (remove 'b')", (await _dir.GetUserAsync("lst-u")).Attributes["roles-app"].OrderBy(x => x).SequenceEqual(["a", "c"]));
        var ldapView = _ldap.UserAttributes("lst-u", "roles-app", "cpf");
        Out.Check("LDAP enxerga a mesma lista (atributo personalizado)", ldapView.GetValueOrDefault("roles-app")?.OrderBy(x => x).SequenceEqual(["a", "c"]) == true, string.Join(",", ldapView.GetValueOrDefault("roles-app") ?? []));

        var emptyInsert = await Catch(() => _dir.UpdateUserAsync("lst-u", insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = [] }));
        var afterEmpty = (await _dir.GetUserAsync("lst-u")).Attributes.GetValueOrDefault("roles-app");
        Out.Info($"insertAttributes com lista vazia → {(emptyInsert is null ? "aceito" : emptyInsert.Kind + ": " + Short(emptyInsert.Message))}; lista depois = [{string.Join(",", afterEmpty ?? [])}] (chave {(afterEmpty is null ? "ausente" : "presente")})");
        Out.Check("lista vazia não deixa lixo (remove ou ignora de forma determinística)", emptyInsert is not null || afterEmpty is null || afterEmpty.Length == 0 || afterEmpty.SequenceEqual(["a", "c"]));

        await _dir.UpdateUserAsync("lst-u", insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = ["x", "y"] });
        await _dir.UpdateUserAsync("lst-u", removeAttributes: ["roles-app"]);
        Out.Check("removeAttributes apaga o atributo de lista (GraphQL)", !(await _dir.GetUserAsync("lst-u")).Attributes.ContainsKey("roles-app"));
        Out.Check("removeAttributes apaga o atributo de lista (LDAP)", !_ldap.UserAttributes("lst-u", "roles-app").ContainsKey("roles-app"));
        var again = await Catch(() => _dir.UpdateUserAsync("lst-u", removeAttributes: ["roles-app"]));
        Out.Info($"removeAttributes repetido (já ausente) → {(again is null ? "aceito (idempotente)" : again.Kind + ": " + Short(again.Message))}");
        var native = await Catch(() => _dir.UpdateUserAsync("lst-u", removeAttributes: ["mail"]));
        Out.Info($"removeAttributes de atributo nativo (mail) → {(native is null ? "aceito" : native.Kind + ": " + Short(native.Message))}");
        Out.Check("e-mail preservado após tentar remover o atributo nativo", (await _dir.GetUserAsync("lst-u")).Email == "lst-u@lab.test");
        await Expect("2 valores em atributo NÃO lista (cpf) → recusado", LldapErrorKind.Invalid, () => _dir.UpdateUserAsync("lst-u", insertAttributes: new Dictionary<string, string[]> { ["cpf"] = ["1", "2"] }));
        await Expect("atributo inexistente no esquema → recusado", LldapErrorKind.Invalid, () => _dir.UpdateUserAsync("lst-u", insertAttributes: new Dictionary<string, string[]> { ["nao-definido"] = ["1"] }));
    }

    private async Task Schema()
    {
        Out.Line();
        Out.Line("== Esquema de atributos ==");
        await _dir.AddUserAttributeAsync("roles-saldo360", "STRING", true);
        Out.Check("addUserAttribute de lista com hífen é aceito", (await _dir.GetUserSchemaAsync()).Any(a => a.Name == "roles-saldo360" && a.IsList));
        await Expect("addUserAttribute repetido → Conflict", LldapErrorKind.Conflict, () => _dir.AddUserAttributeAsync("roles-saldo360", "STRING", true));
        var underscore = await Catch(() => _dir.AddUserAttributeAsync("roles_saldo360", "STRING", true));
        Out.Check("nome com sublinhado é recusado", underscore is not null, underscore is null ? "ACEITO" : $"{underscore.Kind}: {Short(underscore.Message)}");
    }

    private async Task Passwords()
    {
        Out.Line();
        Out.Line("== Senhas (LDAP Password Modify, sem argumento/log) ==");
        await _dir.CreateUserAsync("pw-u", "pw-u@lab.test", "Senha");
        var pre = await Catch(async () => { await Task.Run(() => LldapLdapClient.CanBind(lab.Options, "pw-u", "qualquer-coisa-123")); });
        Out.Check("usuário recém-criado (sem senha) não autentica", pre is null && !LldapLdapClient.CanBind(lab.Options, "pw-u", "qualquer-coisa-123"));
        var first = Out.NewPassword("p1");
        _ldap.SetPassword("pw-u", first);
        Out.Check("senha inicial definida; bind do usuário funciona", LldapLdapClient.CanBind(lab.Options, "pw-u", first));
        var second = Out.NewPassword("p2");
        _ldap.SetPassword("pw-u", second);
        Out.Check("redefinição: senha nova funciona e a antiga deixa de funcionar",
            LldapLdapClient.CanBind(lab.Options, "pw-u", second) && !LldapLdapClient.CanBind(lab.Options, "pw-u", first));
        _ldap.SetPassword("pw-u", second);
        Out.Check("definir a mesma senha duas vezes é aceito (idempotente)", LldapLdapClient.CanBind(lab.Options, "pw-u", second));

        var unicode = "Sénha-ção-✓-" + Out.NewPassword("u");
        _ldap.SetPassword("pw-u", unicode);
        Out.Check("senha com acentos/Unicode é aceita e autentica", LldapLdapClient.CanBind(lab.Options, "pw-u", unicode));

        var userLdap = new LldapLdapClient(lab.Options, "pw-u", () => unicode);
        var mine = Out.NewPassword("mine");
        userLdap.SetPassword("pw-u", mine);
        Out.Check("o próprio usuário altera a senha por Password Modify (sem informar a antiga)", LldapLdapClient.CanBind(lab.Options, "pw-u", mine));
        Out.Info("Atenção: o servidor não exige a senha antiga na troca pelo próprio usuário; 'alterar senha' do usuário final deve verificar a atual por bind antes.");

        foreach (var weak in new[] { "abc", "a", "" })
        {
            var e = await Catch(async () => _ldap.SetPassword("pw-u", weak));
            Out.Info($"Password Modify com {weak.Length} caractere(s) → {(e is null ? "ACEITO" : e.Kind + ": " + Short(e.Message))}");
        }

        var strong = Out.NewPassword("re");
        _ldap.SetPassword("pw-u", strong);
        Out.Check("senha forte definida depois dos testes de senha fraca", LldapLdapClient.CanBind(lab.Options, "pw-u", strong));
        var weakAccepted = await Catch(async () => _ldap.SetPassword("pw-u", "abc")) is null;
        Out.Check("o servidor NÃO impõe política de tamanho no Password Modify (a política é do AccessGateway)", weakAccepted);
        var missing = await Catch(async () => _ldap.SetPassword("nao-existe", Out.NewPassword("x")));
        Out.Check("Password Modify em usuário inexistente → falha classificada", missing is not null, missing is null ? "ACEITO" : $"{missing.Kind}: {Short(missing.Message)}");
    }

    private async Task IdentityStability()
    {
        Out.Line();
        Out.Line("== Estabilidade de identidade (base do 'sub') ==");
        await _dir.CreateUserAsync("sub-u", "sub-u@lab.test", "Sub Antes");
        var before = await _dir.GetUserAsync("sub-u");
        await _dir.UpdateUserAsync("sub-u", email: "sub-novo@lab.test", displayName: "Sub Depois");
        var after = await _dir.GetUserAsync("sub-u");
        Out.Check("nome e e-mail mudaram", after.DisplayName == "Sub Depois" && after.Email == "sub-novo@lab.test");
        Out.Check("username (user_id), uuid e data de criação inalterados", before.Id == after.Id && before.Uuid == after.Uuid && before.CreationDate == after.CreationDate);
        var entry = _ldap.SearchUsers("(uid=sub-u)").Single();
        Out.Check("LDAP entryuuid == uuid do GraphQL (elo person_id ↔ diretório)", entry.EntryUuid == after.Uuid, $"{entry.EntryUuid} vs {after.Uuid}");
        Out.Check("LDAP localiza pelo e-mail novo e não pelo antigo",
            _ldap.SearchUsers($"(mail={LldapLdapClient.EscapeFilterValue("sub-novo@lab.test")})").Count == 1 && _ldap.SearchUsers($"(mail={LldapLdapClient.EscapeFilterValue("sub-u@lab.test")})").Count == 0);
        var data = await _gql.ExecuteAsync("{__type(name:\"UpdateUserInput\"){inputFields{name}}}");
        var fields = data.GetProperty("__type").GetProperty("inputFields").EnumerateArray().Select(f => f.GetProperty("name").GetString()).ToList();
        Out.Check("UpdateUserInput não tem campo de novo username (renomear é impossível; id só identifica)", !fields.Any(f => f is "newId" or "userId" or "username" or "newUsername"), string.Join(",", fields));
        Out.Info("O 'sub' do Authelia é chaveado por username (T09.3.9b.1, 38 verificações com Authelia 4.39.28); aqui se provou o lado do diretório: o username não muda com edição de nome/e-mail.");
    }

    private async Task Groups()
    {
        Out.Line();
        Out.Line("== Associação de grupos: GraphQL × LDAP ==");
        var gid = await _dir.CreateGroupAsync("cmp-g");
        await _dir.CreateUserAsync("cmp-u", "cmp-u@lab.test", "Cmp");
        await _dir.AddToGroupAsync("cmp-u", gid);
        await _dir.AddToGroupAsync("cmp-u", lab.Groups["service-accounts"]);
        var gqlGroups = (await _dir.GetUserAsync("cmp-u")).Groups.Select(g => g.DisplayName).OrderBy(x => x).ToList();
        var ldapGroups = _ldap.SearchUsers("(uid=cmp-u)").Single().MemberOf.Select(dn => dn.Split(',')[0].Replace("cn=", "")).OrderBy(x => x).ToList();
        Out.Check("memberOf (LDAP) == grupos (GraphQL)", gqlGroups.SequenceEqual(ldapGroups), $"gql=[{string.Join(",", gqlGroups)}] ldap=[{string.Join(",", ldapGroups)}]");
        Out.Check("busca de membros do grupo (LDAP) contém o usuário", _ldap.GroupMembers("cmp-g").Any(dn => dn.StartsWith("uid=cmp-u,", StringComparison.Ordinal)));
        var filtered = await _dir.ListUsersAsync(new { memberOf = "cmp-g" });
        Out.Check("users(filters:{memberOf}) filtra por grupo", filtered.Select(u => u.Id).SequenceEqual(["cmp-u"]));
        await _dir.RemoveFromGroupAsync("cmp-u", gid);
        Out.Check("remoção reflete no LDAP imediatamente", !_ldap.GroupMembers("cmp-g").Any(dn => dn.StartsWith("uid=cmp-u,", StringComparison.Ordinal)));
        Out.Check("injeção em filtro LDAP é neutralizada pelo escape", _ldap.SearchUsers($"(uid={LldapLdapClient.EscapeFilterValue("*)(uid=*")})").Count == 0);
    }
}
