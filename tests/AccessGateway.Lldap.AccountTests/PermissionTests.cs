namespace AccessGateway.Lldap.AccountTests;

/// <summary>Privilégios REAIS das contas técnicas provisionadas pelo scripts/lldap-gateway-accounts.sh, usando a biblioteca com FileSecretSource.</summary>
public class PermissionTests
{
    private static IReadOnlyList<string> L(params string[] v) => v;

    private static NewLldapUser NewUser(string uid) => new(uid, $"{uid}@lab.test", $"Nome {uid}");

    [Fact]
    public async Task Gateway_api_cria_e_atualiza_usuarios_grupos_e_atributos()
    {
        using var api = Lab.Directory("gateway-api", Lab.ApiSecret);
        using var raw = new RawGraphQl("gateway-api", Lab.ApiSecret);
        var uid = Lab.Uid("api");

        // o que a biblioteca cobre
        var created = await api.CreateUserAsync(NewUser(uid));
        await api.UpdateUserAsync(uid, new LldapUserUpdate(DisplayName: "Atualizado", Email: $"novo-{uid}@lab.test"));
        Assert.Equal("Atualizado", (await api.GetUserAsync(uid)).DisplayName);
        Assert.Equal(created.Uuid, (await api.GetUserAsync(uid)).Uuid);

        // grupos e atributos do esquema: fora do escopo da biblioteca, mas é o que o privilégio da conta precisa permitir
        var group = Lab.Uid("grp");
        var (g, ge) = await raw.RunAsync($"mutation{{createGroup(name:\"{group}\"){{id}}}}");
        Assert.Null(ge);
        Assert.Equal(ChangeResult.Applied, await api.AddUserToGroupAsync(uid, group));
        Assert.Equal(ChangeResult.AlreadyInState, await api.AddUserToGroupAsync(uid, group));
        Assert.Equal(ChangeResult.Applied, await api.RemoveUserFromGroupAsync(uid, group));
        var gid = g.GetProperty("createGroup").GetProperty("id").GetInt32();
        Assert.Null((await raw.RunAsync($"mutation{{deleteGroup(groupId:{gid}){{ok}}}}")).Error);

        var attr = $"a{Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(4)).ToLowerInvariant()}";
        Assert.Null((await raw.RunAsync($"mutation{{addUserAttribute(name:\"{attr}\",attributeType:STRING,isList:true,isVisible:true,isEditable:true){{ok}}}}")).Error);
        await api.SetAttributesAsync(uid, new Dictionary<string, IReadOnlyList<string>> { [attr] = L("x", "y") });
        Assert.Equal(["x", "y"], (await api.GetUserAsync(uid)).Attributes[attr].Order());
        Assert.Equal(ChangeResult.Applied, await api.RemoveAttributeValuesAsync(uid, attr, ["x"]));
        await api.RemoveAttributesAsync(uid, [attr]);
        Assert.False((await api.GetUserAsync(uid)).Attributes.ContainsKey(attr));
    }

    [Fact]
    public async Task Gateway_pw_define_e_redefine_senha_de_usuario_comum()
    {
        using var api = Lab.Directory("gateway-api", Lab.ApiSecret);
        using var pw = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.PwSecret));
        var uid = Lab.Uid("pw");
        await api.CreateUserAsync(NewUser(uid));
        var first = Lab.NewPassword();
        var second = Lab.NewPassword();

        await pw.SetPasswordAsync(uid, first);
        Assert.True(await pw.VerifyPasswordAsync(uid, first));
        await pw.SetPasswordAsync(uid, second);
        Assert.True(await pw.VerifyPasswordAsync(uid, second));
        Assert.False(await pw.VerifyPasswordAsync(uid, first));
    }

    [Fact]
    public async Task Gateway_pw_nao_redefine_senha_de_conta_lldap_admin_nem_tem_privilegio_GraphQL()
    {
        using var api = Lab.Directory("gateway-api", Lab.ApiSecret);
        using var apiPw = new LdapPasswordClient(Lab.Ldap("gateway-api", Lab.ApiSecret));
        using var pw = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.PwSecret));
        var victim = Lab.Uid("admvictim");
        var victimPw = Lab.NewPassword();
        await api.CreateUserAsync(NewUser(victim));
        await api.AddUserToGroupAsync(victim, "lldap_admin");
        await apiPw.SetPasswordAsync(victim, victimPw);

        var denied = await Lab.Fails(() => pw.SetPasswordAsync(victim, Lab.NewPassword()));
        Assert.Equal(LldapErrorKind.PermissionDenied, denied.Kind);
        Assert.True(await pw.VerifyPasswordAsync(victim, victimPw)); // senha da conta admin intacta

        // GraphQL com a credencial de gateway-pw: leitura é permitida ao perfil; qualquer escrita não
        using var weak = Lab.Directory("gateway-pw", Lab.PwSecret);
        Assert.Contains(victim, (await weak.ListUsersAsync()).Select(u => u.UserId));
        var target = Lab.Uid("tgt");
        await api.CreateUserAsync(NewUser(target));
        foreach (var act in new Func<Task>[]
                 {
                     () => weak.CreateUserAsync(NewUser(Lab.Uid("no"))),
                     () => weak.UpdateUserAsync(target, new LldapUserUpdate(DisplayName: "x")),
                     () => weak.AddUserToGroupAsync(target, "lldap_admin"),
                     () => weak.SetAttributesAsync(target, new Dictionary<string, IReadOnlyList<string>> { ["cpf"] = L("1") }),
                     () => weak.RemoveAttributesAsync(target, ["cpf"]),
                 })
        {
            Assert.Equal(LldapErrorKind.PermissionDenied, (await Lab.Fails(act)).Kind);
        }

        using var raw = new RawGraphQl("gateway-pw", Lab.PwSecret);
        Assert.StartsWith("Unauthorized", (await raw.RunAsync("mutation{createGroup(name:\"nao-pode\"){id}}")).Error);
        Assert.StartsWith("Unauthorized", (await raw.RunAsync("mutation{addUserAttribute(name:\"naopode\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}")).Error);
        Assert.Equal("Nome " + target, (await api.GetUserAsync(target)).DisplayName); // nada foi alterado
    }

    [Fact]
    public async Task Gateway_api_tambem_alcanca_o_Password_Modify_inclusive_de_admins_por_isso_a_politica_usa_gateway_pw()
    {
        using var api = Lab.Directory("gateway-api", Lab.ApiSecret);
        using var apiPw = new LdapPasswordClient(Lab.Ldap("gateway-api", Lab.ApiSecret));
        var common = Lab.Uid("c");
        var admin = Lab.Uid("a");
        await api.CreateUserAsync(NewUser(common));
        await api.CreateUserAsync(NewUser(admin));
        await api.AddUserToGroupAsync(admin, "lldap_admin");

        var p1 = Lab.NewPassword();
        var p2 = Lab.NewPassword();
        await apiPw.SetPasswordAsync(common, p1);
        await apiPw.SetPasswordAsync(admin, p2); // capacidade de redefinir a senha de um administrador
        Assert.True(await apiPw.VerifyPasswordAsync(common, p1));
        Assert.True(await apiPw.VerifyPasswordAsync(admin, p2));
    }

    [Fact]
    public async Task Credenciais_sao_independentes_e_nenhuma_excecao_as_contem()
    {
        var apiPassword = await Lab.ApiSecret.GetSecretAsync();
        var pwPassword = await Lab.PwSecret.GetSecretAsync();
        Assert.NotEqual(apiPassword, pwPassword);
        using var ldapApi = new LdapPasswordClient(Lab.Ldap("gateway-api", Lab.PwSecret)); // senha trocada de propósito
        using var ldapPw = new LdapPasswordClient(Lab.Ldap("gateway-pw", Lab.ApiSecret));
        var e1 = await Lab.Fails(() => ldapApi.SetPasswordAsync("alguem", Lab.NewPassword()));
        var e2 = await Lab.Fails(() => ldapPw.SetPasswordAsync("alguem", Lab.NewPassword()));
        using var gqlApi = Lab.Directory("gateway-api", Lab.PwSecret);
        var e3 = await Lab.Fails(() => gqlApi.GetUserAsync("gateway-api"));

        Assert.All([e1, e2, e3], e => Assert.Equal(LldapErrorKind.InvalidCredentials, e.Kind));
        Assert.All([e1.ToString(), e2.ToString(), e3.ToString()], t =>
        {
            Assert.DoesNotContain(apiPassword, t);
            Assert.DoesNotContain(pwPassword, t);
        });
    }
}
