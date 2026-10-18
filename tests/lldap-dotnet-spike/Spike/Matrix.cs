using LldapDotnetSpike.Client;

namespace LldapDotnetSpike;

/// <summary>
/// Matriz de privilégios medida: a MESMA bateria de operações executada pela conta gateway-api com cada perfil
/// (nenhum grupo embutido, lldap_strict_readonly, lldap_password_manager, lldap_admin). Nada é presumido: o resultado é o observado.
/// </summary>
internal sealed class Matrix(Lab lab)
{
    private static readonly (string Key, string? Group)[] Profiles =
    [
        ("none", null), ("readonly", "lldap_strict_readonly"), ("pwmgr", "lldap_password_manager"), ("admin", "lldap_admin"),
    ];

    public static readonly string[] Ops =
    [
        "GraphQL login", "users (listar)", "user (consultar)", "groups (listar)", "schema (ler)",
        "createUser", "updateUser nome/e-mail", "updateUser atributo string (cpf)", "updateUser atributo lista (roles-app)",
        "removeAttributes (lista)", "addUserToGroup (grupo de app)", "removeUserFromGroup", "createGroup", "deleteGroup",
        "addUserToGroup lldap_admin (escalada)", "addUserAttribute (esquema)", "deleteUser",
        "LDAP bind próprio", "LDAP busca de usuários + memberOf", "LDAP busca de membros de grupo",
        "Password Modify em usuário comum", "Password Modify na própria conta", "Password Modify em conta lldap_admin (tomada)",
    ];

    private readonly Dictionary<string, Dictionary<string, string>> _results = [];
    private readonly SortedSet<string> _denials = [];

    public async Task RunAsync()
    {
        Out.Line("== Matriz de privilégios (gateway-api ∈ service-accounts + perfil) ==");
        foreach (var (key, group) in Profiles)
        {
            await lab.SetProfileAsync(group);
            _results[key] = await RunProfileAsync(key);
            Out.Check($"perfil {key}: bateria completa executada", _results[key].Count == Ops.Length, $"{_results[key].Count(r => r.Value.StartsWith("OK"))} OK");
        }

        PrintTable();
        var admin = _results["admin"];
        Out.Check("perfil admin: todas as operações permitidas (controle positivo)", admin.Values.All(v => v.StartsWith("OK")),
            string.Join("; ", admin.Where(v => !v.Value.StartsWith("OK")).Select(v => $"{v.Key}={v.Value}")));
        Out.Check("perfil none: nenhuma operação de escrita permitida (controle negativo)",
            !_results["none"]["createUser"].StartsWith("OK") && !_results["none"]["Password Modify em usuário comum"].StartsWith("OK"));
    }

    private async Task<Dictionary<string, string>> RunProfileAsync(string p)
    {
        // Fixtures preparados pela conta admin nativa (nunca pela gateway-api).
        var target = $"tgt-{p}";
        var appGroup = await lab.Admin.CreateGroupAsync($"app-{p}");
        var tmpGroup = await lab.Admin.CreateGroupAsync($"tmp-{p}");
        await lab.Admin.CreateUserAsync(target, $"{target}@lab.test", "Alvo", new Dictionary<string, string[]> { ["cpf"] = ["11111111111"], ["roles-app"] = ["a", "b"] });
        await lab.Admin.CreateUserAsync($"del-{p}", $"del-{p}@lab.test", "Remover");
        await lab.Admin.CreateUserAsync($"pwt-{p}", $"pwt-{p}@lab.test", "Senha alvo");
        await lab.Admin.CreateUserAsync($"vic-{p}", $"vic-{p}@lab.test", "Admin vítima");
        await lab.Admin.AddToGroupAsync($"vic-{p}", lab.Groups["lldap_admin"]);
        await lab.Admin.AddToGroupAsync(target, appGroup);
        var victimPw = Out.NewPassword("vic");
        lab.AdminLdap.SetPassword($"vic-{p}", victimPw);

        using var gql = lab.NewGatewayGql();
        var dir = new LldapDirectory(gql);
        var ldap = lab.NewGatewayLdap();
        var r = new Dictionary<string, string>();

        async Task Op(string name, Func<Task<string?>> act)
        {
            try
            {
                var note = await act();
                r[name] = note is null ? "OK" : $"OK ({note})";
            }
            catch (LldapException e) when (e.Kind == LldapErrorKind.Forbidden) { r[name] = "NEGADO"; _denials.Add(Trim(e.Message)); }
            catch (LldapException e) { r[name] = $"ERRO {e.Kind}: {Trim(e.Message)}"; }
        }

        async Task<string?> Void(Func<Task> f) { await f(); return null; }

        await Op("GraphQL login", () => Void(() => gql.LoginAsync()));
        await Op("users (listar)", async () => $"{(await dir.ListUsersAsync()).Count} usuários");
        await Op("user (consultar)", async () => (await dir.GetUserAsync(target)).Id == target ? null : "outro usuário");
        await Op("groups (listar)", async () => $"{(await dir.ListGroupsAsync()).Count} grupos");
        await Op("schema (ler)", async () => $"{(await dir.GetUserSchemaAsync()).Count} atributos");
        await Op("createUser", () => Void(() => dir.CreateUserAsync($"new-{p}", $"new-{p}@lab.test", "Novo")));
        await Op("updateUser nome/e-mail", () => Void(() => dir.UpdateUserAsync(target, email: $"{target}-2@lab.test", displayName: "Alvo 2")));
        await Op("updateUser atributo string (cpf)", () => Void(() => dir.UpdateUserAsync(target, insertAttributes: new Dictionary<string, string[]> { ["cpf"] = ["22222222222"] })));
        await Op("updateUser atributo lista (roles-app)", () => Void(() => dir.UpdateUserAsync(target, insertAttributes: new Dictionary<string, string[]> { ["roles-app"] = ["x", "y", "z"] })));
        await Op("removeAttributes (lista)", () => Void(() => dir.UpdateUserAsync(target, removeAttributes: ["roles-app"])));
        await Op("addUserToGroup (grupo de app)", () => Void(() => dir.AddToGroupAsync(target, tmpGroup)));
        await Op("removeUserFromGroup", () => Void(() => dir.RemoveFromGroupAsync(target, appGroup)));
        await Op("createGroup", () => Void(() => dir.CreateGroupAsync($"gw-{p}")));
        await Op("deleteGroup", () => Void(() => dir.DeleteGroupAsync(tmpGroup)));
        await Op("addUserToGroup lldap_admin (escalada)", async () =>
        {
            await dir.AddToGroupAsync(target, lab.Groups["lldap_admin"]);
            await lab.Admin.RemoveFromGroupAsync(target, lab.Groups["lldap_admin"]); // desfaz o furo para não contaminar as demais medições
            return "ESCALADA POSSÍVEL";
        });
        await Op("addUserAttribute (esquema)", () => Void(() => dir.AddUserAttributeAsync($"attr{p}", "STRING", false)));
        await Op("deleteUser", () => Void(() => dir.DeleteUserAsync($"del-{p}")));
        await Op("LDAP bind próprio", () => Void(() => Task.Run(ldap.CheckBind)));
        await Op("LDAP busca de usuários + memberOf", async () =>
        {
            var all = ldap.SearchUsers("(objectClass=person)");
            var t = all.FirstOrDefault(u => u.Uid == target);
            return $"{all.Count} entradas; alvo {(t is null ? "invisível" : $"memberOf={t.MemberOf.Count}")}";
        });
        await Op("LDAP busca de membros de grupo", async () => $"{ldap.GroupMembers("lldap_admin").Count} membros em lldap_admin");
        await Op("Password Modify em usuário comum", async () =>
        {
            var pw = Out.NewPassword("pwt");
            ldap.SetPassword($"pwt-{p}", pw);
            return LldapLdapClient.CanBind(lab.Options, $"pwt-{p}", pw) ? "senha efetiva" : "aceita mas sem efeito";
        });
        await Op("Password Modify na própria conta", async () =>
        {
            var pw = Out.NewPassword("self");
            ldap.SetPassword(Lab.Gateway, pw);
            var ok = LldapLdapClient.CanBind(lab.Options, Lab.Gateway, pw);
            lab.AdminLdap.SetPassword(Lab.Gateway, lab.GatewayPassword); // restaura a senha do laboratório
            return ok ? "senha efetiva" : "aceita mas sem efeito";
        });
        await Op("Password Modify em conta lldap_admin (tomada)", async () =>
        {
            var pw = Out.NewPassword("take");
            ldap.SetPassword($"vic-{p}", pw);
            return LldapLdapClient.CanBind(lab.Options, $"vic-{p}", pw) ? "TOMADA DE CONTA ADMIN POSSÍVEL" : "aceita mas sem efeito";
        });

        _ = victimPw;
        return r;
    }

    private void PrintTable()
    {
        Out.Line();
        Out.Line("MATRIX-BEGIN");
        Out.Line("| Operação | none | lldap_strict_readonly | lldap_password_manager | lldap_admin |");
        Out.Line("|---|---|---|---|---|");
        foreach (var op in Ops)
        {
            Out.Line($"| {op} | {string.Join(" | ", Profiles.Select(pr => _results[pr.Key].GetValueOrDefault(op, "-").Replace("|", "/")))} |");
        }

        Out.Line("MATRIX-END");
        foreach (var d in _denials) Out.Info($"mensagem de negação observada: {d}");
        Out.Line();
    }

    private static string Trim(string s) => (s.Length > 140 ? s[..140] + "…" : s).Replace("\n", " ");
}
