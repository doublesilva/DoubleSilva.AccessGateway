using AccessGateway.Identity.Application;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Provisioning.Lldap;
using AccessGateway.Lldap;

namespace AccessGateway.Identity.Lldap.Tests;

/// <summary>Bloqueio EFETIVO pelo Authelia 4.39.28 (configuração LDAP real: mesmo users_filter da produção) com contas provisionadas pelos adaptadores.</summary>
[Collection("lab")]
public class AutheliaBlockingTests(LdapLab lab)
{
    private static DirectoryProfile Profile(string user) => new(user, "Pessoa Ficticia", $"{user}@example.test", null);

    [LabFact]
    public async Task Conta_criada_bloqueada_nao_autentica_nem_com_senha_valida_e_so_o_SetAccessState_libera()
    {
        var dir = lab.Api();
        var w = new LldapDirectoryWriter(dir);
        var user = LdapLab.Uid("au");
        var person = Guid.NewGuid();
        var password = lab.Fresh("human");

        // 1) sem senha: não autentica
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.CreateUserAsync(new CreateDirectoryUser(person, Profile(user), 1), default)).Status);
        Assert.False(await lab.AutheliaLoginAsync(user, LdapLab.NewSecret("chute")));

        // 2) senha válida definida pelo operador: AINDA bloqueada (gateway-disabled)
        using (var pw = lab.PasswordClient()) await pw.SetPasswordAsync(user, password);
        Assert.Contains(DirectoryEvidence.BlockedGroup, (await dir.GetUserAsync(user)).Groups);
        Assert.False(await lab.AutheliaLoginAsync(user, password));
        Assert.False(await lab.AutheliaLoginAsync(user, LdapLab.NewSecret("errada")));

        // 3) SetAccessState(Allowed) explícito: autentica
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Allowed, 2), default)).Status);
        Assert.True(await lab.AutheliaLoginAsync(user, password));
        Assert.False(await lab.AutheliaLoginAsync(user, LdapLab.NewSecret("errada")));

        // 4) bloquear de novo: volta a recusar com a mesma senha válida
        Assert.Equal(DirectoryWriteStatus.Applied, (await w.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Blocked, 3), default)).Status);
        Assert.False(await lab.AutheliaLoginAsync(user, password));
    }

    [LabFact]
    public async Task Contas_de_service_accounts_continuam_excluidas_e_conta_comum_nao_bloqueada_autentica()
    {
        // conta técnica com credencial válida: excluída do login humano pelo filtro
        Assert.False(await lab.AutheliaLoginAsync("gateway-pw", lab.PwPassword));
        Assert.False(await lab.AutheliaLoginAsync("gateway-api", lab.ApiPassword));

        // controle: conta comum fora de gateway-disabled e de service-accounts, com senha válida, autentica (o filtro não bloqueia a mais)
        var user = LdapLab.Uid("ctl");
        var password = lab.Fresh("ctl");
        await lab.CreateForeignUserAsync(user);
        using (var pw = lab.PasswordClient()) await pw.SetPasswordAsync(user, password);
        Assert.True(await lab.AutheliaLoginAsync(user, password));

        // o provisionamento humano não consegue se apropriar de conta técnica
        var res = await new LldapDirectoryWriter(lab.Api()).CreateUserAsync(new CreateDirectoryUser(Guid.NewGuid(), Profile("gateway-pw"), 1), default);
        Assert.Equal((DirectoryWriteStatus.Conflict, "TechnicalAccount"), (res.Status, res.Code));
        Assert.False(await lab.AutheliaLoginAsync("gateway-pw", lab.PwPassword));
    }
}

/// <summary>Fluxo completo: identidade no PostgreSQL → outbox → processador/executor → adapters reais → LLDAP; reconciliação com o leitor real.</summary>
[Collection("lab")]
public class ProvisioningFlowTests(LdapLab lab)
{
    private static Guid OpId(ProvisioningKind kind, Guid person, long version) => ProvisioningIds.Intent(kind, person, version).OperationId;

    private static ProvisioningProcessor Processor(PgLab pg, LldapDirectoryWriter writer)
        => new(pg.Queue, pg.Reader, new DirectoryProvisioningExecutor(writer));

    private static ReconciliationProcessor Reconciler(PgLab pg, ILldapDirectory dir) => new(pg.Queue, pg.Reader, new LldapDirectoryReader(dir));

    [LabFact]
    public async Task Fluxo_completo_cria_bloqueado_atualiza_e_libera_em_ordem_e_o_Authelia_so_autentica_depois()
    {
        await using var pg = await PgLab.CreateAsync();
        var dir = lab.Api();
        var processor = Processor(pg, new LldapDirectoryWriter(dir));
        var v1 = (await pg.Service.CreateAsync(Data.Command())).Value;
        var v2 = (await pg.Service.ActivateAsync(v1.PersonId, v1.Version)).Value; // já Active quando a CreateUser roda
        var v3 = (await pg.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v2.Version, FullName: "Nome Segundo"))).Value;

        var outcomes = await processor.ProcessAvailableAsync(10);

        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.SetAccessState, ProvisioningKind.UpdateUser], outcomes.Select(o => o.Kind));
        Assert.All(outcomes, o => Assert.Equal(ProcessingResult.Succeeded, o.Result));
        var u = await dir.GetUserAsync(v1.Username);
        Assert.Equal(("Nome Segundo", v1.PersonId.ToString("D"), v3.Version.ToString()), (u.DisplayName, u.Attributes[DirectoryEvidence.PersonId].Single(), u.Attributes[DirectoryEvidence.ProfileVersion].Single()));
        Assert.DoesNotContain(DirectoryEvidence.BlockedGroup, u.Groups); // liberada só pelo SetAccessState (status Active)
        Assert.Equal(IdentityStatus.Active, (await pg.Service.GetAsync(v1.PersonId)).Value.Status);
        Assert.DoesNotContain(u.Attributes.Keys, k => k.Contains("cpf", StringComparison.OrdinalIgnoreCase));

        var password = lab.Fresh("flow");
        using (var pw = lab.PasswordClient()) await pw.SetPasswordAsync(v1.Username, password);
        Assert.True(await lab.AutheliaLoginAsync(v1.Username, password));
        Assert.Empty(await Reconciler(pg, dir).ReconcileAllAsync(5)); // nada a reconciliar
    }

    [LabFact]
    public async Task Resposta_perdida_apos_a_escrita_vira_reconciliacao_Applied_sem_nova_escrita_e_a_fila_segue()
    {
        await using var pg = await PgLab.CreateAsync();
        var faults = lab.Faults();
        var dir = lab.Api(faults);
        var processor = Processor(pg, new LldapDirectoryWriter(dir));
        var v1 = (await pg.Service.CreateAsync(Data.Command())).Value;
        await pg.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"));
        faults.Add(DirectoryEvidence.ProfileVersion, Fault.ResponseLost);

        var first = (await processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.ReconciliationRequired, "WriteUnknown"), (first.Result, first.Code));
        Assert.Null(await processor.ProcessNextAsync()); // nada de repetição nem da operação seguinte

        var report = await Reconciler(pg, dir).ReconcileAsync(first.OperationId);

        Assert.Equal((ReconciliationDecision.Applied, ReconciliationResult.Concluded), (report.Decision, report.Result));
        Assert.Equal(1, (await dir.ListUsersAsync()).Count(u => u.UserId == v1.Username)); // uma conta só: não houve segunda criação
        Assert.Equal(ProvisioningKind.UpdateUser, (await processor.ProcessNextAsync())!.Kind);
        Assert.Equal("Nome Segundo", (await dir.GetUserAsync(v1.Username)).DisplayName);
    }

    [LabFact]
    public async Task Escrita_parcial_e_inconclusiva_bloqueia_a_fila_ate_a_retomada_explicita()
    {
        await using var pg = await PgLab.CreateAsync();
        var faults = lab.Faults();
        var dir = lab.Api(faults);
        var writer = new LldapDirectoryWriter(dir);
        var processor = Processor(pg, writer);
        var v1 = (await pg.Service.CreateAsync(Data.Command())).Value;
        await pg.Service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"));
        faults.Add("addUserToGroup(userId", Fault.NotSent);

        var first = (await processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.ReconciliationRequired, "PartialWrite"), (first.Result, first.Code));
        var reconciler = Reconciler(pg, dir);
        var report = await reconciler.ReconcileAsync(first.OperationId);
        Assert.Equal((ReconciliationDecision.Inconclusive, ReconciliationResult.StillRequired), (report.Decision, report.Result));
        Assert.Null(await processor.ProcessNextAsync()); // a UpdateUser continua bloqueada

        // decisão do operador: retomar a escrita (idempotente); só então a evidência existe e a reconciliação conclui
        var v = (await pg.Service.GetAsync(v1.PersonId)).Value;
        Assert.Equal(DirectoryWriteStatus.Applied, (await writer.CreateUserAsync(new CreateDirectoryUser(v.PersonId, new DirectoryProfile(v.Username, v.FullName, v.Email, v.Phone), v.Version), default)).Status);
        Assert.Equal(ReconciliationResult.Concluded, (await reconciler.ReconcileAsync(first.OperationId)).Result);
        Assert.Equal(ProvisioningKind.UpdateUser, (await processor.ProcessNextAsync())!.Kind);
    }

    [LabFact]
    public async Task Timeout_sem_efeito_resulta_em_NotApplied_e_a_repeticao_depende_de_decisao_explicita()
    {
        await using var pg = await PgLab.CreateAsync();
        var faults = lab.Faults();
        var dir = lab.Api(faults, TimeSpan.FromSeconds(1));
        var processor = Processor(pg, new LldapDirectoryWriter(dir));
        var v1 = (await pg.Service.CreateAsync(Data.Command())).Value;
        faults.Add("createUser(user", Fault.TimeoutNotApplied);

        var first = (await processor.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.ReconciliationRequired, "WriteUnknown"), (first.Result, first.Code));
        Assert.DoesNotContain(await lab.Api().ListUsersAsync(), u => u.UserId == v1.Username);

        var reconciler = Reconciler(pg, lab.Api());
        var report = await reconciler.ReconcileAsync(first.OperationId);
        Assert.Equal((ReconciliationDecision.NotApplied, ReconciliationResult.AwaitingRequeueDecision), (report.Decision, report.Result));
        Assert.Null(await processor.ProcessNextAsync()); // continua parada até a decisão

        Assert.True(await reconciler.RequeueAsync(report));
        Assert.Equal(ProcessingResult.Succeeded, (await processor.ProcessNextAsync())!.Result);
        Assert.Contains(DirectoryEvidence.BlockedGroup, (await lab.Api().GetUserAsync(v1.Username)).Groups);
    }

    [LabFact]
    public async Task Username_ocupado_por_conta_sem_vinculo_falha_de_forma_definitiva_e_nao_e_reutilizado()
    {
        await using var pg = await PgLab.CreateAsync();
        var dir = lab.Api();
        var foreign = LdapLab.Uid("fx");
        await lab.CreateForeignUserAsync(foreign);
        var v1 = (await pg.Service.CreateAsync(Data.Command(username: foreign, email: $"{foreign}-id@example.test"))).Value;
        var processor = Processor(pg, new LldapDirectoryWriter(dir));

        var outcome = (await processor.ProcessNextAsync())!;

        Assert.Equal((ProcessingResult.Failed, "UsernameBelongsToOther"), (outcome.Result, outcome.Code));
        Assert.Empty((await dir.GetUserAsync(foreign)).Attributes); // a conta alheia não foi apropriada
        Assert.Null(await processor.ProcessNextAsync());
        var obs = await new LldapDirectoryReader(dir).ReadAsync(new DirectoryLookup(v1.PersonId, ProvisioningKind.CreateUser, new ProvisioningIdentity(v1.PersonId, v1.Username, v1.FullName, v1.Email, v1.Phone, v1.Status, v1.Version)), default);
        Assert.Equal(DirectoryAccountState.ConflictingAccount, obs.Account);
    }
}
