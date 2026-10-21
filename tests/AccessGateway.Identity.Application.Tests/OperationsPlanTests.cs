using System.Text.RegularExpressions;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;
using Npgsql;

namespace AccessGateway.Identity.Application.Tests;

internal static class OpsSql
{
    public static string Read(string name)
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Directory.GetParent(dir)?.FullName)
        {
            var p = Path.Combine(dir, "scripts", "sql", name);
            if (File.Exists(p)) return File.ReadAllText(p);
        }

        throw new FileNotFoundException($"scripts/sql/{name} não encontrado a partir de {AppContext.BaseDirectory}");
    }

    public static async Task<string?> ErrorOfAsync(NpgsqlDataSource ds, string sql)
    {
        try
        {
            await using var cmd = ds.CreateCommand(sql);
            await cmd.ExecuteNonQueryAsync();
            return null;
        }
        catch (PostgresException e)
        {
            return e.SqlState;
        }
    }
}

/// <summary>Fontes de dados com os papéis de menor privilégio (scripts/sql/identity-roles.sql). Papéis são globais no cluster: classes que os usam ficam na mesma coleção.</summary>
internal sealed class Roles : IAsyncDisposable
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private const string Pw = "Lab-roles-pw-0001"; // fictícia, só do laboratório descartável

    public required NpgsqlDataSource Api { get; init; }

    public required NpgsqlDataSource Worker { get; init; }

    public required NpgsqlDataSource Monitor { get; init; }

    public required NpgsqlDataSource Nobody { get; init; }

    public static async Task<Roles> CreateAsync(Lab lab)
    {
        await Gate.WaitAsync();
        try
        {
            await lab.ExecAsync(OpsSql.Read("identity-roles.sql"));
            await lab.ExecAsync($"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'agw_nobody') THEN CREATE ROLE agw_nobody NOLOGIN; END IF; END $$;");
            foreach (var r in new[] { "agw_api", "agw_worker", "agw_monitor", "agw_nobody" })
                await lab.ExecAsync($"ALTER ROLE {r} LOGIN PASSWORD '{Pw}'");
            await lab.ExecAsync($"DO $$ BEGIN EXECUTE format('GRANT CONNECT ON DATABASE %I TO agw_nobody', current_database()); END $$;");
        }
        finally
        {
            Gate.Release();
        }

        NpgsqlDataSource For(string role) => NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder(lab.ConnectionString) { Username = role, Password = Pw, Pooling = true, MaxPoolSize = 8 }.ConnectionString);
        return new Roles { Api = For("agw_api"), Worker = For("agw_worker"), Monitor = For("agw_monitor"), Nobody = For("agw_nobody") };
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var d in new[] { Api, Worker, Monitor, Nobody }) await d.DisposeAsync();
    }
}

[Collection("roles")]
public class RolePrivilegeTests
{
    private const string Denied = PostgresErrorCodes.InsufficientPrivilege;

    [PgFact]
    public async Task Papel_da_API_cria_edita_ativa_desativa_e_registra_intencoes_sem_poder_apagar_nem_mexer_na_fila()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        var service = new IdentityService(new IdentityStore(roles.Api), lab.Protector);

        var v1 = (await service.CreateAsync(Data.Command())).Value;
        var v2 = (await service.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v1.Version, FullName: "Nome Segundo"))).Value;
        var v3 = (await service.ActivateAsync(v1.PersonId, v2.Version)).Value;
        Assert.True((await service.DisableAsync(v1.PersonId, v3.Version)).Succeeded);
        Assert.Equal(4, await lab.ScalarAsync<long>("SELECT count(*) FROM identity.provisioning_operations"));
        Assert.Equal(v1.PersonId, (await service.GetAsync(v1.PersonId)).Value.PersonId);

        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "DELETE FROM identity.identities")); // sem DELETE no papel (e o gatilho também proíbe)
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "DELETE FROM identity.provisioning_operations"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "UPDATE identity.provisioning_operations SET state = 'Failed'"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "UPDATE identity.username_reservations SET username = 'x'"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "TRUNCATE identity.identities"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "CREATE TABLE identity.intruso (id int)"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Api, "SELECT * FROM identity.identities_for_directory"));
    }

    [PgFact]
    public async Task Papel_do_worker_processa_a_fila_le_so_pela_visao_sem_cpf_e_nao_escreve_em_identidades()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        var api = new IdentityService(new IdentityStore(roles.Api), lab.Protector);
        var people = new List<IdentityView>();
        for (var i = 0; i < 3; i++) people.Add((await api.CreateAsync(Data.Command())).Value);
        var executor = new FakeExecutor();
        var queue = new ProvisioningStore(roles.Worker);
        var processor = new ProvisioningProcessor(queue, new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(roles.Worker)), executor);

        // fluxo normal, falha confirmada + reenfileiramento e resultado desconhecido + reconciliação, tudo com o papel do worker
        executor.Script(ProvisioningIds.Intent(ProvisioningKind.CreateUser, people[1].PersonId, 1).OperationId, ProvisioningExecutionResult.ConfirmedFailure("Rejected"));
        executor.Script(ProvisioningIds.Intent(ProvisioningKind.CreateUser, people[2].PersonId, 1).OperationId, ProvisioningExecutionResult.OutcomeUnknown("Timeout"));
        var outcomes = await processor.ProcessAvailableAsync(10);
        Assert.Equal(new[] { ProcessingResult.Succeeded, ProcessingResult.Failed, ProcessingResult.ReconciliationRequired }, outcomes.Select(o => o.Result).Order());

        var failed = (await queue.GetAsync(ProvisioningIds.Intent(ProvisioningKind.CreateUser, people[1].PersonId, 1).OperationId))!;
        Assert.True((await queue.RequeueAsync(failed.OperationId, failed.Version, TimeSpan.Zero)).Succeeded);
        var directory = new InMemoryDirectory();
        var reconciler = new ReconciliationProcessor(queue, new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(roles.Worker)), new FakeDirectoryReader(directory));
        var unknownId = ProvisioningIds.Intent(ProvisioningKind.CreateUser, people[2].PersonId, 1).OperationId;
        var report = await reconciler.ReconcileAsync(unknownId);
        Assert.Equal(ReconciliationResult.AwaitingRequeueDecision, report.Result); // diretório vazio: ausência comprovada ⇒ NotApplied aguarda decisão
        Assert.True(await reconciler.RequeueAsync(report));
        var again = await processor.ProcessAvailableAsync(10);
        Assert.Equal(2, again.Count); // a falha reenfileirada e a reconciliada como NotApplied
        var lease = await queue.AcquireNextAsync(TimeSpan.FromMilliseconds(100)); // nada mais executável
        Assert.Null(lease);

        // recuperação de posse vencida com o mesmo papel
        var extra = (await api.CreateAsync(Data.Command())).Value;
        var held = (await queue.AcquireNextAsync(TimeSpan.FromMilliseconds(200)))!;
        await Task.Delay(500);
        Assert.Single(await queue.RecoverExpiredAsync());
        Assert.Equal(extra.PersonId, held.Operation.PersonId);

        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Worker, "SELECT id FROM identity.identities"));
        Assert.Equal(PostgresErrorCodes.UndefinedColumn, await OpsSql.ErrorOfAsync(roles.Worker, "SELECT cpf_hmac FROM identity.identities_for_directory")); // a visão não tem coluna de CPF
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Worker, "UPDATE identity.identities SET full_name = 'x'"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Worker, "INSERT INTO identity.provisioning_operations (operation_id, person_id, kind, state, identity_version) VALUES (gen_random_uuid(), gen_random_uuid(), 'CreateUser', 'Pending', 1)"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Worker, "DELETE FROM identity.provisioning_operations"));
        foreach (var column in new[] { "person_id = gen_random_uuid()", "kind = 'UpdateUser'", "identity_version = 99", "created_at = now()", "version = 99" })
            Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Worker, $"UPDATE identity.provisioning_operations SET {column}"));
        // limitação encontrada: o IdentityStore atual lê TODAS as colunas (inclui os bytes cifrados do CPF), então o worker não pode usá-lo
        var ex = await Assert.ThrowsAnyAsync<Exception>(() => new IdentityStore(roles.Worker).GetAsync(people[0].PersonId));
        Assert.Equal(Denied, (ex as PostgresException ?? ex.InnerException as PostgresException)?.SqlState);
    }

    [PgFact]
    public async Task Papel_de_monitoramento_ve_so_metadados_da_fila()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        await new IdentityService(new IdentityStore(roles.Api), lab.Protector).CreateAsync(Data.Command());

        Assert.Equal(1, await ScalarAsync(roles.Monitor, "SELECT count(*) FROM identity.provisioning_operations"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Monitor, "SELECT * FROM identity.provisioning_operations")); // inclui lease_token
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Monitor, "SELECT lease_token FROM identity.provisioning_operations"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Monitor, "SELECT count(*) FROM identity.identities"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Monitor, "UPDATE identity.provisioning_operations SET state = 'Failed'"));
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Monitor, "SELECT * FROM identity.identities_for_directory"));
    }

    [PgFact]
    public async Task Sem_concessao_nada_e_acessivel_e_o_script_de_papeis_e_idempotente()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        await lab.ExecAsync(OpsSql.Read("identity-roles.sql")); // segunda aplicação
        await lab.ExecAsync(OpsSql.Read("identity-roles.sql"));

        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Nobody, "SELECT count(*) FROM identity.provisioning_operations")); // PUBLIC não tem USAGE no esquema
        Assert.Equal(Denied, await OpsSql.ErrorOfAsync(roles.Nobody, "SELECT count(*) FROM identity.identities"));
        // nenhum dos papéis é superusuário, cria papel/banco ou herda
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM pg_roles WHERE rolname IN ('agw_api','agw_worker','agw_monitor') AND (rolsuper OR rolcreatedb OR rolcreaterole OR rolreplication OR rolinherit OR rolbypassrls)"));
        // ninguém recebeu TRUNCATE; DELETE só existe para o agw_api nas tabelas de vínculos (T09.9.1/T09.9.2: revogar = remover a linha; o histórico fica na auditoria)
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM information_schema.table_privileges WHERE table_schema = 'identity' AND grantee IN ('agw_api','agw_worker','agw_monitor') AND privilege_type = 'TRUNCATE'"));
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM information_schema.table_privileges WHERE table_schema = 'identity' AND grantee IN ('agw_api','agw_worker','agw_monitor') AND privilege_type = 'DELETE' AND NOT (grantee = 'agw_api' AND table_name IN ('application_accesses', 'oidc_identity_links'))"));
        var script = OpsSql.Read("identity-roles.sql");
        
        Assert.DoesNotMatch(new Regex(@"PASSWORD\s+'[^']+'", RegexOptions.IgnoreCase), string.Join('\n', script.Split('\n').Where(l => !l.TrimStart().StartsWith("--", StringComparison.Ordinal))));
    }


    [PgFact]
    public async Task Worker_processa_CreateUser_UpdateUser_e_SetAccessState_pela_visao_com_versao_e_acesso_corretos()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        var api = new IdentityService(new IdentityStore(roles.Api), lab.Protector);
        var v1 = (await api.CreateAsync(Data.Command())).Value;
        var v2 = (await api.ActivateAsync(v1.PersonId, v1.Version)).Value;
        var v3 = (await api.UpdateProfileAsync(new UpdateProfileCommand(v1.PersonId, v2.Version, FullName: "Nome Segundo"))).Value;
        var executor = new FakeExecutor();
        var processor = new ProvisioningProcessor(new ProvisioningStore(roles.Worker), new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(roles.Worker)), executor);

        var outcomes = await processor.ProcessAvailableAsync(10);

        Assert.All(outcomes, o => Assert.Equal(ProcessingResult.Succeeded, o.Result));
        Assert.Equal([ProvisioningKind.CreateUser, ProvisioningKind.SetAccessState, ProvisioningKind.UpdateUser], outcomes.Select(o => o.Kind)); // ordem da identidade
        Assert.Equal(
            [(ProvisioningKind.CreateUser, 1L, false, AccessState.Blocked), (ProvisioningKind.SetAccessState, 2L, false, AccessState.Allowed), (ProvisioningKind.UpdateUser, 3L, true, null)],
            executor.Calls.Select(c => (c.Kind, c.OperationIdentityVersion, c.IsLatest, c.DesiredAccess))); // identity_version, estado atual × versão da operação, criação bloqueada
        Assert.All(executor.Calls, c => Assert.Equal(v3.Version, c.Identity.Version));
        Assert.Equal("Nome Segundo", executor.Calls.First().Identity.FullName); // dados ATUAIS lidos pela visão
    }

    [PgFact]
    public async Task Endurecimento_nenhum_papel_cria_objetos_altera_o_esquema_desliga_gatilhos_ou_herda_privilegios()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        var all = new[] { roles.Api, roles.Worker, roles.Monitor };

        // propriedade: nenhum objeto do esquema pertence a um papel operacional
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'identity' AND pg_get_userbyid(c.relowner) ~ '^agw_'"));
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'identity' AND pg_get_userbyid(p.proowner) ~ '^agw_'"));
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM pg_namespace WHERE nspname = 'identity' AND pg_get_userbyid(nspowner) ~ '^agw_'"));
        // privilégios efetivos de esquema/banco e papéis predefinidos
        foreach (var role in new[] { "agw_api", "agw_worker", "agw_monitor" })
        {
            Assert.False(await lab.ScalarAsync<bool>($"SELECT has_schema_privilege('{role}', 'identity', 'CREATE')"));
            Assert.False(await lab.ScalarAsync<bool>($"SELECT has_schema_privilege('{role}', 'public', 'CREATE')"));
            Assert.False(await lab.ScalarAsync<bool>($"SELECT has_database_privilege('{role}', current_database(), 'CREATE')"));
            Assert.False(await lab.ScalarAsync<bool>($"SELECT has_database_privilege('{role}', current_database(), 'TEMP')"));
            Assert.True(await lab.ScalarAsync<bool>($"SELECT has_database_privilege('{role}', current_database(), 'CONNECT')"));
            foreach (var predefined in new[] { "pg_read_all_data", "pg_write_all_data", "pg_monitor", "pg_execute_server_program", "pg_read_server_files", "pg_write_server_files" })
                Assert.False(await lab.ScalarAsync<bool>($"SELECT pg_has_role('{role}', '{predefined}', 'USAGE')"));
        }

        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid IN (m.member, m.roleid) WHERE r.rolname IN ('agw_api','agw_worker','agw_monitor')")); // sem herança de outros papéis
        // PUBLIC não tem nada no esquema: tabelas, visão, funções, sequências, privilégios padrão do dono
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM information_schema.table_privileges WHERE table_schema = 'identity' AND grantee = 'PUBLIC'"));
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM information_schema.routine_privileges WHERE routine_schema = 'identity' AND grantee = 'PUBLIC'"));
        Assert.Equal(0, await lab.ScalarAsync<long>("SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'identity' AND c.relkind = 'S' AND c.relacl::text LIKE '%=%' AND c.relacl::text ~ '(^|,)=[rwU]'"));
        // nenhum papel tem DDL, gatilho, função privilegiada ou escalada
        foreach (var ds in all)
        {
            foreach (var sql in new[]
                     {
                         "CREATE TABLE identity.intruso (id int)", "CREATE TEMP TABLE t (id int)", "CREATE SCHEMA intruso", "CREATE FUNCTION identity.f() RETURNS int LANGUAGE sql AS 'SELECT 1'",
                         "ALTER TABLE identity.provisioning_operations ADD COLUMN x int", "ALTER TABLE identity.provisioning_operations DISABLE TRIGGER ALL",
                         "ALTER TABLE identity.identities DISABLE TRIGGER trg_identities_no_delete", "DROP VIEW identity.identities_for_directory", "DROP TABLE identity.provisioning_operations",
                         "SET session_replication_role = replica", "SET ROLE postgres", "ALTER ROLE agw_worker SUPERUSER", "CREATE EXTENSION IF NOT EXISTS pgcrypto",
                         "SELECT pg_read_file('/etc/passwd')", "COPY (SELECT 1) TO PROGRAM 'id'", "CREATE POLICY p ON identity.identities USING (true)",
                         "SELECT identity.prov_ops_before_update()", "SELECT identity.forbid_physical_delete()",
                     })
                Assert.Contains(await OpsSql.ErrorOfAsync(ds, sql), new[] { Denied, PostgresErrorCodes.InsufficientPrivilege });
        }

        // os gatilhos continuam valendo para a API (a revogação em PUBLIC não os desliga): troca de username é recusada pelo banco
        var service = new IdentityService(new IdentityStore(roles.Api), lab.Protector);
        var v = (await service.CreateAsync(Data.Command())).Value;
        Assert.Equal(PostgresErrorCodes.CheckViolation, await OpsSql.ErrorOfAsync(roles.Api, $"UPDATE identity.identities SET username = 'outro' WHERE id = '{v.PersonId}'"));
    }
    private static async Task<long> ScalarAsync(NpgsqlDataSource ds, string sql)
    {
        await using var cmd = ds.CreateCommand(sql);
        return (long)(await cmd.ExecuteScalarAsync())!;
    }
}

[Collection("roles")]
public class ProvisioningMonitorQueryTests
{
    private sealed record Limits(int PendingWarn = 99999, int PendingCrit = 99999, int RrCrit = 99999, int Backlog = 99, int Stall = 99999);

    private static async Task<Dictionary<string, object?>> RunAsync(NpgsqlDataSource ds, Limits? l = null)
    {
        l ??= new Limits();
        var sql = OpsSql.Read("provisioning-monitor.sql");
        foreach (var (name, value) in new[] { ("pending_warn_s", l.PendingWarn), ("pending_crit_s", l.PendingCrit), ("rr_crit_s", l.RrCrit), ("backlog_warn", l.Backlog), ("stall_s", l.Stall) })
            sql = sql.Replace(":" + name, value.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
        Assert.DoesNotMatch(new Regex(@"(?<![:\w]):[a-z_]+\b"), string.Join('\n', sql.Split('\n').Where(x => !x.TrimStart().StartsWith("--", StringComparison.Ordinal)))); // nenhuma variável sem valor
        await using var cmd = ds.CreateCommand(sql);
        await using var r = await cmd.ExecuteReaderAsync();
        Assert.True(await r.ReadAsync());
        var row = new Dictionary<string, object?>();
        for (var i = 0; i < r.FieldCount; i++) row[r.GetName(i)] = r.IsDBNull(i) ? null : r.GetValue(i);
        Assert.False(await r.ReadAsync()); // uma única linha
        return row;
    }

    private static string Severity(Dictionary<string, object?> row) => (string)row["severity"]!;

    private static string Reasons(Dictionary<string, object?> row) => (string)row["reasons"]!;

    [PgFact]
    public async Task Fila_vazia_ou_so_com_concluidas_e_OK_e_a_consulta_nao_expoe_identidades()
    {
        await using var lab = await Lab.CreateAsync();
        var row = await RunAsync(lab.DataSource);
        Assert.Equal(("OK", ""), (Severity(row), Reasons(row)));
        Assert.All(new[] { "pending", "pending_due", "processing", "processing_expired", "failed", "reconciliation_required", "max_open_per_person" }, k => Assert.Equal(0L, row[k]));
        Assert.DoesNotContain(row.Keys, k => k.Contains("person", StringComparison.OrdinalIgnoreCase) && k != "max_open_per_person");

        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var queue = new ProvisioningStore(lab.DataSource);
        await queue.CompleteAsync((await queue.AcquireNextAsync(TimeSpan.FromMinutes(1)))!);
        Assert.Equal(("OK", 0L), (Severity(await RunAsync(lab.DataSource)), (await RunAsync(lab.DataSource))["pending"]));
        Assert.NotEqual(Guid.Empty, v.PersonId);
    }

    [PgFact]
    public async Task Pending_vencida_antiga_gera_WARN_e_CRIT_e_pending_em_backoff_nao_alarma()
    {
        await using var lab = await Lab.CreateAsync();
        await lab.Service.CreateAsync(Data.Command());
        Assert.Equal(("OK", 1L), (Severity(await RunAsync(lab.DataSource)), (await RunAsync(lab.DataSource))["pending_due"]));
        var warn = await RunAsync(lab.DataSource, new Limits(PendingWarn: 0));
        Assert.Equal(("WARN", "pending_old"), (Severity(warn), Reasons(warn)));
        var crit = await RunAsync(lab.DataSource, new Limits(PendingWarn: 0, PendingCrit: 0));
        Assert.Equal("CRIT", Severity(crit));

        // em backoff (próxima tentativa no futuro): Pending, mas não vencida ⇒ não é "antiga"
        var queue = new ProvisioningStore(lab.DataSource);
        var failed = (await queue.FailAsync((await queue.AcquireNextAsync(TimeSpan.FromMinutes(1)))!, "Busy", TimeSpan.Zero)).Value;
        await queue.RequeueAsync(failed.OperationId, failed.Version, TimeSpan.FromMinutes(10));
        var waiting = await RunAsync(lab.DataSource, new Limits(PendingWarn: 0, PendingCrit: 0, Stall: 0));
        Assert.Equal(("OK", 1L, 0L), (Severity(waiting), waiting["pending"], waiting["pending_due"]));
    }

    [PgFact]
    public async Task Failed_e_ReconciliationRequired_e_posse_vencida_sao_sinalizadas()
    {
        await using var lab = await Lab.CreateAsync();
        var queue = new ProvisioningStore(lab.DataSource);
        for (var i = 0; i < 3; i++) await lab.Service.CreateAsync(Data.Command());

        var failed = (await queue.FailAsync((await queue.AcquireNextAsync(TimeSpan.FromMinutes(1)))!, "Rejected", TimeSpan.Zero)).Value;
        var failedRow = await RunAsync(lab.DataSource);
        Assert.Equal(("CRIT", 1L), (Severity(failedRow), failedRow["failed"]));
        Assert.Contains("failed", Reasons(failedRow));
        await queue.RequeueAsync(failed.OperationId, failed.Version, TimeSpan.FromMinutes(10));

        await queue.MarkUnknownAsync((await queue.AcquireNextAsync(TimeSpan.FromMinutes(1)))!, "Timeout");
        var rr = await RunAsync(lab.DataSource);
        Assert.Equal(("WARN", "reconciliation_required", 1L), (Severity(rr), Reasons(rr), rr["reconciliation_required"]));
        var rrOld = await RunAsync(lab.DataSource, new Limits(RrCrit: 0));
        Assert.Equal("CRIT", Severity(rrOld));
        Assert.Contains("reconciliation_old", Reasons(rrOld));

        await queue.AcquireNextAsync(TimeSpan.FromMilliseconds(150));
        await Task.Delay(400);
        var expired = await RunAsync(lab.DataSource);
        Assert.Equal(("CRIT", 1L), (Severity(expired), expired["processing_expired"]));
        Assert.Contains("lease_expired", Reasons(expired));
    }

    [PgFact]
    public async Task Acumulo_por_identidade_e_ausencia_de_progresso()
    {
        await using var lab = await Lab.CreateAsync();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var version = v.Version;
        for (var i = 0; i < 5; i++) version = (await lab.Service.UpdateProfileAsync(new UpdateProfileCommand(v.PersonId, version, FullName: "Nome " + (char)('A' + i)))).Value.Version;

        var backlog = await RunAsync(lab.DataSource, new Limits(Backlog: 5));
        Assert.Equal(("WARN", 6L), (Severity(backlog), backlog["max_open_per_person"]));
        Assert.Contains("backlog_per_identity", Reasons(backlog));

        await Task.Delay(1100);
        var stalled = await RunAsync(lab.DataSource, new Limits(Stall: 1));
        Assert.Equal("CRIT", Severity(stalled)); // trabalho vencido, nada em andamento, sem transição há > 1 s
        Assert.Contains("no_progress", Reasons(stalled));
        var working = new ProvisioningStore(lab.DataSource);
        await working.AcquireNextAsync(TimeSpan.FromMinutes(5));
        Assert.DoesNotContain("no_progress", Reasons(await RunAsync(lab.DataSource, new Limits(Stall: 1)))); // alguém está processando
    }

    [PgFact]
    public async Task A_consulta_roda_com_o_papel_de_monitoramento()
    {
        await using var lab = await Lab.CreateAsync();
        await using var roles = await Roles.CreateAsync(lab);
        await new IdentityService(new IdentityStore(roles.Api), lab.Protector).CreateAsync(Data.Command());
        var row = await RunAsync(roles.Monitor);
        Assert.Equal((1L, "OK"), (row["pending"], Severity(row)));
    }
}
