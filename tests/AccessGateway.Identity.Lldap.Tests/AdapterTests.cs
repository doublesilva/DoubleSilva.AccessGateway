using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Application;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Provisioning.Lldap;
using AccessGateway.Lldap;

namespace AccessGateway.Identity.Lldap.Tests;

[Collection("lab")]
public class AdapterTests(LdapLab lab)
{
    private static DirectoryProfile Profile(string user, string name = "Pessoa Ficticia", string? phone = null) => new(user, name, $"{user}@example.test", phone);

    private static ProvisioningIdentity View(string user, Guid person, long version = 1, string name = "Pessoa Ficticia", string? phone = null)
        => new(person, user, name, $"{user}@example.test", phone, IdentityStatus.Pending, version);

    private static ProvisioningOperation Op(ProvisioningKind kind, Guid person, long version)
        => new(Guid.NewGuid(), person, kind, ProvisioningState.ReconciliationRequired, 1, 1, default, default, default, null, "Timeout", 3, version);

    private static async Task<DirectoryObservation> Read(LldapDirectory dir, ProvisioningKind kind, ProvisioningIdentity v)
        => await new LldapDirectoryReader(dir).ReadAsync(new DirectoryLookup(v.PersonId, kind, v), default);

    private static ReconciliationDecision Decide(ProvisioningKind kind, ProvisioningIdentity v, long opVersion, DirectoryObservation obs)
        => ReconciliationEvidence.Assess(Op(kind, v.PersonId, opVersion), v, obs).Decision;

    private async Task<(LldapDirectory Dir, LldapDirectoryWriter W, string User, Guid Person)> Created(string prefix = "w", Guid? person = null)
    {
        var dir = lab.Api();
        var w = new LldapDirectoryWriter(dir);
        var user = LdapLab.Uid(prefix);
        var id = person ?? Guid.NewGuid();
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(id, Profile(user), 1), default)).Status);
        return (dir, w, user, id);
    }

    [LabFact]
    public async Task Compatibilidade_de_atributos_sublinhado_recusado_hifen_aceito_minusculas_e_esquema_obrigatorio()
    {
        // sublinhado: recusado pelo LLDAP real (a T09.5.9 assumira o contrário)
        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => lab.Gql("mutation{addUserAttribute(name:\"gateway_person_id\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}"));
        Assert.Contains("Valid characters", ex.Message);
        // maiúsculas viram minúsculas no esquema
        await lab.Gql("mutation{addUserAttribute(name:\"Gateway-Probe-Case\",attributeType:STRING,isList:false,isVisible:true,isEditable:true){ok}}");
        var names = (await lab.Gql("{schema{userSchema{attributes{name isHardcoded}}}}")).GetProperty("schema").GetProperty("userSchema").GetProperty("attributes")
            .EnumerateArray().Select(a => a.GetProperty("name").GetString()!).ToList();
        Assert.Contains("gateway-probe-case", names);
        // os nomes do contrato existem no esquema e já estão no formato aceito
        foreach (var n in new[] { DirectoryEvidence.PersonId, DirectoryEvidence.ProfileVersion, DirectoryEvidence.AccessVersion, DirectoryEvidence.ProfileApplying, DirectoryEvidence.AccessApplying })
        {
            Assert.Matches("^[a-z0-9-]+$", n);
            Assert.Contains(n, names);
        }

        // atributo fora do esquema: a escrita é recusada e nada muda
        var (dir, _, user, _) = await Created("c");
        var rejected = await Assert.ThrowsAsync<LldapException>(() => dir.SetAttributesAsync(user, new Dictionary<string, IReadOnlyList<string>> { ["gateway-fora-do-esquema"] = ["1"] }));
        Assert.Equal((LldapErrorKind.Rejected, WriteOutcome.NotApplied), (rejected.Kind, rejected.WriteOutcome));
        // atributo ausente na conta: simplesmente não aparece
        Assert.False((await dir.GetUserAsync(user)).Attributes.ContainsKey(DirectoryEvidence.AccessVersion));
        // atributo presente volta como o texto gravado (STRING)
        Assert.Equal("1", (await dir.GetUserAsync(user)).Attributes[DirectoryEvidence.ProfileVersion].Single());
    }

    [LabFact]
    public async Task Criacao_sem_senha_bloqueada_e_vinculada_com_evidencia_reconhecida_como_Applied()
    {
        var (dir, _, user, person) = await Created("n");
        var u = await dir.GetUserAsync(user);

        Assert.Equal(person.ToString("D"), u.Attributes[DirectoryEvidence.PersonId].Single());
        Assert.Contains(DirectoryEvidence.BlockedGroup, u.Groups);
        Assert.Equal(["gateway-person-id", "gateway-profile-applying", "gateway-profile-version"], u.Attributes.Keys.Order()); // sem marca de acesso, sem CPF
        Assert.DoesNotContain(u.Attributes.Keys, k => k.Contains("cpf", StringComparison.OrdinalIgnoreCase));
        // sem senha: nenhuma senha serve (inclusive vazia/aleatória)
        using var pw = lab.PasswordClient();
        Assert.False(await pw.VerifyPasswordAsync(user, LdapLab.NewSecret("x")));
        Assert.False(await pw.VerifyPasswordAsync(user, user));
        var obs = await Read(dir, ProvisioningKind.CreateUser, View(user, person));
        Assert.Equal((DirectoryAccountState.LinkedToPerson, AccessState.Blocked), (obs.Account, obs.Access));
        Assert.Equal(ReconciliationDecision.Applied, Decide(ProvisioningKind.CreateUser, View(user, person), 1, obs));
    }

    [LabFact]
    public async Task Username_de_outra_pessoa_conta_tecnica_ou_sem_vinculo_e_conflito_e_nada_muda()
    {
        var (dir, w, user, person) = await Created("o");
        var foreign = LdapLab.Uid("f");
        await lab.CreateForeignUserAsync(foreign);
        var apiBefore = await dir.GetUserAsync("gateway-api");

        var other = await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), Profile(user), 1), default);
        var unlinked = await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), Profile(foreign), 1), default);
        var technical = await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), Profile("gateway-api"), 1), default);
        var elsewhere = await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(LdapLab.Uid("e")), 1), default);

        Assert.Equal([("UsernameBelongsToOther", DirectoryWriteStatus.Conflict), ("UsernameBelongsToOther", DirectoryWriteStatus.Conflict), ("TechnicalAccount", DirectoryWriteStatus.Conflict), ("PersonLinkedElsewhere", DirectoryWriteStatus.Conflict)],
            new[] { other, unlinked, technical, elsewhere }.Select(x => (x.Code, x.Status)));
        Assert.Equal(person.ToString("D"), (await dir.GetUserAsync(user)).Attributes[DirectoryEvidence.PersonId].Single()); // vínculo intacto
        Assert.Empty((await dir.GetUserAsync(foreign)).Attributes); // conta sem vínculo continua intocada
        var apiAfter = await dir.GetUserAsync("gateway-api");
        Assert.Equal(apiBefore.Attributes.Count, apiAfter.Attributes.Count); // conta técnica não foi apropriada
        Assert.Equal(apiBefore.Groups.Order().ToList(), apiAfter.Groups.Order().ToList());
        // o leitor enxerga username alheio e conta técnica como conflito
        Assert.Equal(DirectoryAccountState.ConflictingAccount, (await Read(dir, ProvisioningKind.CreateUser, View(foreign, Guid.NewGuid()))).Account);
        Assert.Equal(DirectoryAccountState.ConflictingAccount, (await Read(dir, ProvisioningKind.CreateUser, View("gateway-api", Guid.NewGuid()))).Account);
        // atualizar com outro username jamais move o vínculo
        Assert.Equal("UsernameImmutable", (await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile("outro-nome"), 2), default)).Code);
    }

    [LabFact]
    public async Task Atualizacao_de_perfil_com_telefone_e_versao_e_alteracao_de_acesso_com_marcador_proprio()
    {
        var (dir, w, user, person) = await Created("u");

        Assert.Equal(DirectoryWriteStatus.Applied, (await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user, "Nome Novo", "+5551999990001"), 2), default)).Status);
        var u = await dir.GetUserAsync(user);
        Assert.Equal(("Nome Novo", $"{user}@example.test", "+5551999990001", "2"), (u.DisplayName, u.Email, u.Attributes["phone"].Single(), u.Attributes[DirectoryEvidence.ProfileVersion].Single()));
        Assert.Contains(DirectoryEvidence.BlockedGroup, u.Groups); // perfil não mexe no acesso
        var obs = await Read(dir, ProvisioningKind.UpdateUser, View(user, person, 2, "Nome Novo", "+5551999990001"));
        Assert.Equal((2L, true), (obs.AppliedIdentityVersion, obs.ProfileMatches));
        Assert.Null((await Read(dir, ProvisioningKind.SetAccessState, View(user, person, 2, "Nome Novo", "+5551999990001"))).AppliedIdentityVersion); // perfil v2 não prova acesso

        Assert.Equal(DirectoryWriteStatus.Applied, (await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user, "Nome Novo"), 3), default)).Status); // remove o telefone
        Assert.False((await dir.GetUserAsync(user)).Attributes.ContainsKey("phone"));

        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Allowed, 4), default)).Status);
        var allowed = await dir.GetUserAsync(user);
        Assert.DoesNotContain(DirectoryEvidence.BlockedGroup, allowed.Groups);
        Assert.Equal("4", allowed.Attributes[DirectoryEvidence.AccessVersion].Single());
        var obsAccess = await Read(dir, ProvisioningKind.SetAccessState, View(user, person, 4, "Nome Novo"));
        Assert.Equal((AccessState.Allowed, 4L), (obsAccess.Access, obsAccess.AppliedIdentityVersion));
        Assert.Equal(ReconciliationDecision.Applied, Decide(ProvisioningKind.SetAccessState, View(user, person, 4, "Nome Novo"), 4, obsAccess));
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Blocked, 5), default)).Status);
        Assert.Contains(DirectoryEvidence.BlockedGroup, (await dir.GetUserAsync(user)).Groups);
    }

    [LabFact]
    public async Task Repeticoes_idempotentes_e_versao_antiga_nao_sobrescreve()
    {
        var (dir, w, user, person) = await Created("i");
        var create = new CreateDirectoryUser(person, Profile(user), 1);
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.CreateUserAsync(create, default)).Status);
        var update = new UpdateDirectoryUser(person, Profile(user, "Nome Cinco"), 5);
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.UpdateUserAsync(update, default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.UpdateUserAsync(update, default)).Status);
        var access = new SetDirectoryAccess(person, AccessState.Allowed, 6);
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(access, default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.SetAccessStateAsync(access, default)).Status);
        // repetir a CRIAÇÃO depois de liberar o acesso não bloqueia de novo
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.CreateUserAsync(create, default)).Status);
        Assert.DoesNotContain(DirectoryEvidence.BlockedGroup, (await dir.GetUserAsync(user)).Groups);
        // versões antigas não regridem
        Assert.Equal(DirectoryWriteStatus.AlreadyNewer, (await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user, "Nome Antigo"), 3), default)).Status);
        Assert.Equal(DirectoryWriteStatus.AlreadyNewer, (await w.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Blocked, 4), default)).Status);
        var u = await dir.GetUserAsync(user);
        Assert.Equal(("Nome Cinco", "5", "6"), (u.DisplayName, u.Attributes[DirectoryEvidence.ProfileVersion].Single(), u.Attributes[DirectoryEvidence.AccessVersion].Single()));
        Assert.Equal(DirectoryWriteStatus.NotFound, (await w.UpdateUserAsync(new UpdateDirectoryUser(Guid.NewGuid(), Profile(LdapLab.Uid("z")), 2), default)).Status);
    }

    [LabFact]
    public async Task Criacoes_concorrentes_deixam_uma_conta_e_um_vencedor_por_username()
    {
        var dir = lab.Api();
        var w = new LldapDirectoryWriter(dir);
        var same = Guid.NewGuid();
        var sameUser = LdapLab.Uid("cc");
        var contested = LdapLab.Uid("cd");
        var gate = new TaskCompletionSource();
        var a = Enumerable.Range(0, 10).Select(async _ => { await gate.Task; return await w.CreateUserAsync(new CreateDirectoryUser(same, Profile(sameUser), 1), default); }).ToArray();
        var b = Enumerable.Range(0, 8).Select(async i => { await gate.Task; return await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), new DirectoryProfile(contested, "Pessoa Ficticia", $"{contested}-{i}@example.test", null), 1), default); }).ToArray();
        gate.SetResult();
        var ra = await Task.WhenAll(a);
        var rb = await Task.WhenAll(b);

        Assert.All(ra, x => Assert.Contains(x.Status, new[] { DirectoryWriteStatus.Applied, DirectoryWriteStatus.AlreadyApplied }));
        Assert.Equal(1, (await dir.ListUsersAsync()).Count(u => u.UserId == sameUser));
        Assert.Equal(1, rb.Count(x => x.Status == DirectoryWriteStatus.Applied));
        Assert.All(rb.Where(x => x.Status != DirectoryWriteStatus.Applied), x => Assert.Contains(x.Status, new[] { DirectoryWriteStatus.Conflict, DirectoryWriteStatus.Partial }));
        var winners = (await dir.ListUsersAsync()).Where(u => u.UserId == contested).ToList();
        Assert.Single(winners);
        Assert.Contains(DirectoryEvidence.BlockedGroup, winners[0].Groups);
    }

    [LabFact]
    public async Task Falha_antes_da_escrita_nada_muda_e_o_leitor_comprova_ausencia()
    {
        var faults = lab.Faults();
        var dir = lab.Api(faults);
        var w = new LldapDirectoryWriter(dir);
        var user = LdapLab.Uid("fb");
        var person = Guid.NewGuid();
        faults.Add("createUser(user", Fault.NotSent);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default);

        Assert.Equal(DirectoryWriteStatus.NotExecuted, res.Status);
        Assert.DoesNotContain(await lab.Api().ListUsersAsync(), u => u.UserId == user);
        var obs = await Read(lab.Api(), ProvisioningKind.CreateUser, View(user, person));
        Assert.Equal(DirectoryAccountState.Absent, obs.Account);
        Assert.Equal(ReconciliationDecision.NotApplied, Decide(ProvisioningKind.CreateUser, View(user, person), 1, obs));
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default)).Status); // seguro repetir
    }

    [LabFact]
    public async Task Falha_durante_a_escrita_deixa_conta_parcial_ambigua_e_a_repeticao_retoma()
    {
        var faults = lab.Faults();
        var dir = lab.Api(faults);
        var w = new LldapDirectoryWriter(dir);
        var user = LdapLab.Uid("fd");
        var person = Guid.NewGuid();
        faults.Add("addUserToGroup(userId", Fault.NotSent);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default);

        Assert.Equal((DirectoryWriteStatus.Partial, "PartialWrite"), (res.Status, res.Code));
        var half = await lab.Api().GetUserAsync(user);
        Assert.DoesNotContain(DirectoryEvidence.BlockedGroup, half.Groups); // existe SEM o bloqueio concluído
        Assert.False(half.Attributes.ContainsKey(DirectoryEvidence.ProfileVersion)); // e sem a evidência final
        var obs = await Read(lab.Api(), ProvisioningKind.CreateUser, View(user, person));
        Assert.Equal(DirectoryAccountState.Ambiguous, obs.Account);
        Assert.Equal(ReconciliationDecision.Inconclusive, Decide(ProvisioningKind.CreateUser, View(user, person), 1, obs));
        // enquanto incompleta, nenhuma outra escrita é aceita
        Assert.Equal("AccountIncomplete", (await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user), 2), default)).Code);
        Assert.Equal("AccountIncomplete", (await w.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Allowed, 2), default)).Code);

        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default)).Status); // retoma
        var done = await lab.Api().GetUserAsync(user);
        Assert.Contains(DirectoryEvidence.BlockedGroup, done.Groups);
        Assert.Equal("1", done.Attributes[DirectoryEvidence.ProfileVersion].Single());
        Assert.Equal(1, (await lab.Api().ListUsersAsync()).Count(u => u.UserId == user));
    }

    [LabFact]
    public async Task Resposta_perdida_apos_a_ultima_etapa_e_Unknown_mas_a_consulta_prova_Applied()
    {
        var faults = lab.Faults();
        var dir = lab.Api(faults);
        var w = new LldapDirectoryWriter(dir);
        var user = LdapLab.Uid("fr");
        var person = Guid.NewGuid();
        faults.Add(DirectoryEvidence.ProfileVersion, Fault.ResponseLost);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default);

        Assert.Equal(DirectoryWriteStatus.Unknown, res.Status);
        var obs = await Read(lab.Api(), ProvisioningKind.CreateUser, View(user, person));
        Assert.Equal((DirectoryAccountState.LinkedToPerson, AccessState.Blocked), (obs.Account, obs.Access));
        Assert.Equal(ReconciliationDecision.Applied, Decide(ProvisioningKind.CreateUser, View(user, person), 1, obs));
        Assert.Equal(DirectoryWriteStatus.AlreadyApplied, (await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default)).Status);
    }

    [LabFact]
    public async Task Resposta_perdida_na_criacao_da_conta_deixa_marca_de_intencao_a_frente_e_e_inconclusiva()
    {
        var faults = lab.Faults();
        var dir = lab.Api(faults);
        var w = new LldapDirectoryWriter(dir);
        var user = LdapLab.Uid("fc");
        var person = Guid.NewGuid();
        faults.Add("createUser(user", Fault.ResponseLost);

        var res = await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default);

        Assert.Equal(DirectoryWriteStatus.Unknown, res.Status);
        var obs = await Read(lab.Api(), ProvisioningKind.CreateUser, View(user, person));
        Assert.Equal(DirectoryAccountState.Ambiguous, obs.Account); // conta criada, sem bloqueio nem evidência final: nunca "concluída"
        Assert.Equal(ReconciliationDecision.Inconclusive, Decide(ProvisioningKind.CreateUser, View(user, person), 1, obs));
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default)).Status);
    }

    [LabFact]
    public async Task Timeout_sem_efeito_numa_atualizacao_e_NotApplied_pela_marca_de_versao_e_atualizacao_parcial_e_ambigua()
    {
        var (_, _, user, person) = await Created("ft");
        var faults = lab.Faults();
        var dir = lab.Api(faults, TimeSpan.FromSeconds(1));
        var w = new LldapDirectoryWriter(dir);
        faults.Add(DirectoryEvidence.ProfileApplying, Fault.TimeoutNotApplied);

        var res = await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user, "Nome Dois"), 2), default);

        Assert.Equal(DirectoryWriteStatus.Unknown, res.Status);
        var v2 = View(user, person, 2, "Nome Dois");
        var obs = await Read(lab.Api(), ProvisioningKind.UpdateUser, v2);
        Assert.Equal(1L, obs.AppliedIdentityVersion); // a marca nunca representa algo não aplicado
        Assert.Equal(ReconciliationDecision.NotApplied, Decide(ProvisioningKind.UpdateUser, v2, 2, obs));

        // agora o perfil é escrito mas a marca final não: intenção (3) à frente da aplicada (1) ⇒ ambíguo
        var faults2 = lab.Faults();
        var w2 = new LldapDirectoryWriter(lab.Api(faults2));
        faults2.Add(DirectoryEvidence.ProfileVersion, Fault.NotSent);
        Assert.Equal(DirectoryWriteStatus.Partial, (await w2.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user, "Nome Tres"), 3), default)).Status);
        var v3 = View(user, person, 3, "Nome Tres");
        var partial = await Read(lab.Api(), ProvisioningKind.UpdateUser, v3);
        Assert.Equal(DirectoryAccountState.Ambiguous, partial.Account);
        Assert.Equal("Nome Tres", (await lab.Api().GetUserAsync(user)).DisplayName); // o perfil mudou, mas a marca NÃO diz v3
        Assert.Equal("1", (await lab.Api().GetUserAsync(user)).Attributes[DirectoryEvidence.ProfileVersion].Single());
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.UpdateUserAsync(new UpdateDirectoryUser(person, Profile(user, "Nome Tres"), 3), default)).Status); // retoma
    }

    [LabFact]
    public async Task Usernames_com_ponto_e_sublinhado_sao_aceitos_e_email_repetido_e_conflito_sem_conta_nova()
    {
        // username com ponto/sublinhado (o domínio aceita) — comportamento REAL do LLDAP
        var dir = lab.Api();
        var w = new LldapDirectoryWriter(dir);
        foreach (var user in new[] { $"ana.{Guid.NewGuid().ToString("N")[..6]}", $"ana_{Guid.NewGuid().ToString("N")[..6]}" })
        {
            var res = await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), Profile(user), 1), default);
            Assert.Equal(DirectoryWriteStatus.Applied, res.Status);
            Assert.Equal(user, (await dir.GetUserAsync(user)).UserId);
        }

        // e-mail repetido em outra conta: conflito por e-mail, nada concluído
        var (_, _, existing, _) = await Created("em");
        var dup = await w.CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), new DirectoryProfile(LdapLab.Uid("dm"), "Pessoa Ficticia", $"{existing}@example.test", null), 1), default);
        Assert.Equal((DirectoryWriteStatus.Conflict, "EmailInUse"), (dup.Status, dup.Code));
    }
}
