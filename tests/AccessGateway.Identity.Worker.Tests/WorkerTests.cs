using System.Reflection;
using System.Text.Json;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Provisioning.Lldap;
using AccessGateway.Identity.Worker;
using AccessGateway.Lldap;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging.Abstractions;
using Npgsql;

namespace AccessGateway.Identity.Worker.Tests;

public class OptionsTests
{
    private static ProvisioningOptions Valid() => new()
    {
        Enabled = true,
        Database = { Host = "pg", Name = "agw", PasswordFile = "/secrets/pg.pw" },
        Lldap = { BaseUrl = "https://lldap-gql:8443/", PasswordFile = "/secrets/api.pw", CaFile = "/secrets/ca.crt" },
    };

    [Fact]
    public void Padroes_desligado_lote_5_pausa_30_e_configuracao_vazia_e_valida()
    {
        var o = new ProvisioningOptions();
        Assert.Equal((false, 5, 30, true), (o.Enabled, o.BatchSize, o.PollIntervalSeconds, o.Reconcile));
        Assert.Equal("agw_worker", o.Database.Username);
        Assert.Equal("gateway-api", o.Lldap.UserName);
        Assert.Empty(ProvisioningOptionsValidator.Validate(o)); // desligado: não exige banco nem LLDAP
        // o appsettings.json empacotado traz exatamente os padrões documentados
        using var doc = JsonDocument.Parse(File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "appsettings.json")));
        var p = doc.RootElement.GetProperty("Provisioning");
        Assert.Equal((false, 5, 30), (p.GetProperty("Enabled").GetBoolean(), p.GetProperty("BatchSize").GetInt32(), p.GetProperty("PollIntervalSeconds").GetInt32()));
    }

    [Fact]
    public void Configuracao_completa_e_valida_e_ativacao_exige_banco_e_lldap()
    {
        Assert.Empty(ProvisioningOptionsValidator.Validate(Valid()));
        var bare = new ProvisioningOptions { Enabled = true };
        var errors = ProvisioningOptionsValidator.Validate(bare);
        Assert.Contains(errors, e => e.Contains("Database:Host"));
        Assert.Contains(errors, e => e.Contains("Database:Name"));
        Assert.Contains(errors, e => e.Contains("Database:PasswordFile"));
        Assert.Contains(errors, e => e.Contains("Lldap:BaseUrl"));
        Assert.Contains(errors, e => e.Contains("Lldap:PasswordFile"));
    }

    [Theory]
    [InlineData("BatchSize", 0)]
    [InlineData("BatchSize", 101)]
    [InlineData("PollIntervalSeconds", 0)]
    [InlineData("PollIntervalSeconds", 3601)]
    [InlineData("ShutdownGraceSeconds", 0)]
    [InlineData("LeaseSeconds", 5)]
    [InlineData("StallSeconds", 10)]
    public void Valores_fora_da_faixa_impedem_a_inicializacao(string key, int value)
    {
        var o = Valid();
        typeof(ProvisioningOptions).GetProperty(key)!.SetValue(o, value);
        Assert.Contains(ProvisioningOptionsValidator.Validate(o), e => e.Contains(key, StringComparison.Ordinal));
        // mesmo desligado, valores de ciclo inválidos são recusados
        o.Enabled = false;
        Assert.Contains(ProvisioningOptionsValidator.Validate(o), e => e.Contains(key, StringComparison.Ordinal));
    }

    [Fact]
    public void Regras_de_seguranca_https_conta_proibida_e_caminhos_absolutos()
    {
        var o = Valid();
        o.Lldap.BaseUrl = "http://lldap:17170/";
        Assert.Contains(ProvisioningOptionsValidator.Validate(o), e => e.Contains("https://"));
        foreach (var forbidden in new[] { "gateway-pw", "authelia", "admin", "ADMIN" })
        {
            o = Valid();
            o.Lldap.UserName = forbidden;
            Assert.Contains(ProvisioningOptionsValidator.Validate(o), e => e.Contains("gateway-pw"));
        }

        o = Valid();
        o.Database.PasswordFile = "relativo.pw";
        o.Lldap.PasswordFile = "relativo.pw";
        o.Lldap.CaFile = "ca.crt";
        o.Database.SslMode = "Talvez";
        o.Lldap.RequestTimeoutSeconds = 500;
        var errors = ProvisioningOptionsValidator.Validate(o);
        Assert.Contains(errors, e => e.Contains("Database:PasswordFile"));
        Assert.Contains(errors, e => e.Contains("Lldap:PasswordFile"));
        Assert.Contains(errors, e => e.Contains("CaFile"));
        Assert.Contains(errors, e => e.Contains("SslMode"));
        Assert.Contains(errors, e => e.Contains("RequestTimeoutSeconds"));
        o = Valid();
        o.Retry.MaxAttempts = 0;
        o.Retry.JitterRatio = 2;
        o.Retry.Multiplier = 0.5;
        Assert.Equal(3, ProvisioningOptionsValidator.Validate(o).Count);
    }
}

public class HealthTests
{
    private sealed class Clock(DateTimeOffset now) : TimeProvider
    {
        public DateTimeOffset Now { get; set; } = now;

        public override DateTimeOffset GetUtcNow() => Now;
    }

    [Fact]
    public void Arquivo_de_saude_e_atomico_sem_segredos_e_so_com_sinais_permitidos()
    {
        var dir = Path.Combine(Path.GetTempPath(), "agw-health-" + Guid.NewGuid().ToString("N"));
        var path = Path.Combine(dir, "health.json");
        try
        {
            var clock = new Clock(DateTimeOffset.Parse("2026-10-20T12:00:00Z"));
            var h = new WorkerHealth(clock, enabled: true, pollSeconds: 30, stallSeconds: 900);
            h.SetState(WorkerState.Running);
            h.CycleStarted();
            h.Record(new ProcessingTally(Processed: 3, Succeeded: 2, ReconciliationRequired: 1, AwaitingDecision: 1, ReconcileRan: true));
            h.Failure(FailureKind.LldapAuth);
            HealthFile.Write(path, h.Snapshot());

            Assert.False(File.Exists(path + ".tmp"));
            var json = File.ReadAllText(path);
            using var doc = JsonDocument.Parse(json);
            var keys = doc.RootElement.EnumerateObject().Select(p => p.Name).Order().ToList();
            Assert.Equal(["authFailures", "awaitingDecision", "connectionFailures", "cycles", "databaseFailures", "enabled", "failed", "lastCycleUtc", "lastErrorCode", "lastSuccessfulCycleUtc",
                          "leaseLost", "noProgress", "processed", "reconciled", "reconciliationRequired", "retriesExhausted", "retryScheduled", "schema", "skippedCycles", "staleAfterSeconds",
                          "stallSeconds", "startedUtc", "state", "stillRequired", "succeeded", "tlsFailures", "updatedUtc"], keys);
            Assert.Equal("LldapAuth", doc.RootElement.GetProperty("lastErrorCode").GetString());
            Assert.Equal((3, 1L, "Degraded"), (doc.RootElement.GetProperty("processed").GetInt32(), doc.RootElement.GetProperty("authFailures").GetInt64(), doc.RootElement.GetProperty("state").GetString()));
            foreach (var banned in new[] { "password", "senha", "token", "cpf", "username", "email", "secret" })
                Assert.DoesNotContain(banned, json, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Avaliacao_de_saude_desligado_e_saudavel_degradado_atrasado_ou_sem_progresso_nao()
    {
        var t0 = DateTimeOffset.Parse("2026-10-20T12:00:00Z");
        var clock = new Clock(t0);
        var disabled = new WorkerHealth(clock, false, 30, 900);
        disabled.SetState(WorkerState.Disabled);
        Assert.True(HealthFile.Evaluate(disabled.Snapshot(), t0).Healthy);
        Assert.False(HealthFile.Evaluate(disabled.Snapshot(), t0.AddSeconds(HealthSnapshotStale(30) + 1)).Healthy); // arquivo parado ⇒ processo travado
        Assert.False(HealthFile.Evaluate(null, t0).Healthy);

        var enabled = new WorkerHealth(clock, true, 30, 900);
        enabled.SetState(WorkerState.Running);
        enabled.CycleStarted();
        enabled.CycleSucceeded();
        Assert.True(HealthFile.Evaluate(enabled.Snapshot(), t0).Healthy);
        enabled.Failure(FailureKind.LldapTls);
        Assert.Equal((false, "degradado (LldapTls)"), HealthFile.Evaluate(enabled.Snapshot(), t0));
        Assert.Equal(1, enabled.Snapshot().TlsFailures);
        enabled.CycleSucceeded(); // recuperou
        Assert.True(HealthFile.Evaluate(enabled.Snapshot(), t0).Healthy);

        clock.Now = t0.AddSeconds(901); // nenhum ciclo bem-sucedido há mais que StallSeconds
        var stalled = enabled.Snapshot();
        Assert.True(stalled.NoProgress);
        Assert.Equal((false, "sem progresso"), HealthFile.Evaluate(stalled, clock.Now));
    }

    private static int HealthSnapshotStale(int poll) => WorkerHealth.StaleAfter(poll);

    [Fact]
    public void Medidores_de_reconciliacao_refletem_o_ultimo_ciclo_e_os_contadores_acumulam()
    {
        var h = new WorkerHealth(new Clock(DateTimeOffset.UtcNow), true, 30, 900);
        h.Record(new ProcessingTally(Processed: 2, Succeeded: 2, AwaitingDecision: 3, StillRequired: 2, Reconciled: 1, ReconcileRan: true));
        h.Record(new ProcessingTally(Processed: 1, Succeeded: 1, AwaitingDecision: 1, StillRequired: 0, ReconcileRan: true));
        h.Record(new ProcessingTally(Processed: 1, Succeeded: 1, ReconcileRan: false)); // sem reconciliação neste ciclo: medidores preservados
        var s = h.Snapshot();
        Assert.Equal((4, 4, 1, 0), ((int)s.Processed, (int)s.Succeeded, (int)s.AwaitingDecision, (int)s.StillRequired));
        Assert.Equal(1, s.Reconciled);
    }

    [Fact]
    public void Classificacao_de_falhas_de_infraestrutura_sem_usar_texto_de_excecao()
    {
        static Exception Lldap(LldapErrorKind kind, Exception? inner = null)
            => (Exception)typeof(LldapException).GetConstructors(BindingFlags.NonPublic | BindingFlags.Instance)[0].Invoke([kind, "Op", WriteOutcome.NotApplicable, LldapConflictField.None, inner]);

        Assert.Equal(FailureKind.LldapAuth, FailureClassifier.Classify(Lldap(LldapErrorKind.InvalidCredentials)));
        Assert.Equal(FailureKind.LldapAuth, FailureClassifier.Classify(Lldap(LldapErrorKind.PermissionDenied)));
        Assert.Equal(FailureKind.LldapTls, FailureClassifier.Classify(Lldap(LldapErrorKind.Unavailable, new HttpRequestException(HttpRequestError.SecureConnectionError, "detalhe"))));
        Assert.Equal(FailureKind.LldapConnection, FailureClassifier.Classify(Lldap(LldapErrorKind.Unavailable, new HttpRequestException(HttpRequestError.ConnectionError, "recusado"))));
        Assert.Equal(FailureKind.LldapConnection, FailureClassifier.Classify(Lldap(LldapErrorKind.Timeout)));
        Assert.Equal(FailureKind.DbAuth, FailureClassifier.Classify(new PostgresException("m", "ERROR", "ERROR", PostgresErrorCodes.InvalidPassword)));
        Assert.Equal(FailureKind.DbPrivilege, FailureClassifier.Classify(new PostgresException("m", "ERROR", "ERROR", PostgresErrorCodes.InsufficientPrivilege)));
        Assert.Equal(FailureKind.DbConnection, FailureClassifier.Classify(new NpgsqlException("x", new IOException())));
        Assert.Equal(FailureKind.Unexpected, FailureClassifier.Classify(new InvalidOperationException("qualquer coisa")));
        Assert.Equal(FailureKind.DbAuth, FailureClassifier.Classify(new InvalidOperationException("embrulho", new PostgresException("m", "ERROR", "ERROR", PostgresErrorCodes.InvalidPassword))));
    }
}

public class ServiceTests
{
    private sealed class FakeRuntime(Func<CancellationToken, CancellationToken, Task<CycleResult>> cycle) : IWorkerRuntime
    {
        public int Cycles;
        public bool Disposed;

        public async Task<CycleResult> RunCycleAsync(CancellationToken stopping, CancellationToken hardStop)
        {
            Interlocked.Increment(ref Cycles);
            return await cycle(stopping, hardStop);
        }

        public ValueTask DisposeAsync()
        {
            Disposed = true;
            return ValueTask.CompletedTask;
        }
    }

    private sealed class Lifetime : IHostApplicationLifetime
    {
        public volatile bool Stopped;
        public CancellationToken ApplicationStarted => CancellationToken.None;
        public CancellationToken ApplicationStopping => CancellationToken.None;
        public CancellationToken ApplicationStopped => CancellationToken.None;

        public void StopApplication() => Stopped = true;
    }

    private static string TempHealth() => Path.Combine(Path.GetTempPath(), "agw-svc-" + Guid.NewGuid().ToString("N"), "health.json");

    private static ProvisioningWorkerService Build(ProvisioningOptions o, Func<IWorkerRuntime> factory, out WorkerHealth health, out Lifetime lifetime)
    {
        health = new WorkerHealth(TimeProvider.System, o.Enabled, o.PollIntervalSeconds, o.StallSeconds);
        lifetime = new Lifetime();
        return new ProvisioningWorkerService(o, factory, health, NullLogger<ProvisioningWorkerService>.Instance, lifetime);
    }

    [Fact]
    public async Task Desligado_nao_cria_o_runtime_nao_processa_e_publica_Disabled()
    {
        var o = new ProvisioningOptions { HealthFile = TempHealth() };
        var created = 0;
        var service = Build(o, () =>
        {
            created++;
            return new FakeRuntime((_, _) => Task.FromResult(new CycleResult(null, new ProcessingTally())));
        }, out _, out _);

        await service.StartAsync(CancellationToken.None);
        await Task.Delay(300);
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(0, created); // nem banco nem diretório foram sequer montados
        var snapshot = HealthFile.Read(o.HealthFile)!;
        Assert.Equal((false, "Stopping"), (snapshot.Enabled, snapshot.State)); // após a parada
        Assert.Equal(0, snapshot.Cycles);
    }

    [Fact]
    public async Task Habilitado_executa_ciclos_com_pausa_registra_contagens_e_para_sem_novos_ciclos()
    {
        var o = new ProvisioningOptions { Enabled = true, PollIntervalSeconds = 1, HealthFile = TempHealth() };
        var runtime = new FakeRuntime((_, _) => Task.FromResult(new CycleResult(null, new ProcessingTally(Processed: 2, Succeeded: 2))));
        var service = Build(o, () => runtime, out var health, out _);

        await service.StartAsync(CancellationToken.None);
        await Task.Delay(2500);
        await service.StopAsync(CancellationToken.None);

        var cycles = runtime.Cycles;
        Assert.InRange(cycles, 2, 4); // pausa de 1 s entre ciclos
        await Task.Delay(1500);
        Assert.Equal(cycles, runtime.Cycles); // nenhum ciclo novo depois de parar
        Assert.True(runtime.Disposed);
        Assert.Equal(cycles * 2L, health.Snapshot().Succeeded);
        Assert.NotNull(health.Snapshot().LastSuccessfulCycleUtc);
    }

    /// <summary>Espera uma CONDIÇÃO (com limite de tempo), em vez de dormir um tempo fixo: o resultado não depende da velocidade da máquina.</summary>
    private static async Task Until(Func<bool> condition, string what)
    {
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (!condition())
        {
            if (DateTime.UtcNow > deadline) throw new TimeoutException("condição não atingida em 30 s: " + what);
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task Falha_de_infraestrutura_degrada_a_saude_e_a_recuperacao_volta_ao_normal()
    {
        var o = new ProvisioningOptions { Enabled = true, PollIntervalSeconds = 1, HealthFile = TempHealth() };
        var n = 0;
        // O 1º ciclo falha por TLS; o 2º (a recuperação) fica RETIDO até o teste liberar. Assim "Degraded" é observado de forma determinística, mesmo em máquina lenta
        // (antes, um Delay(500) fixo deixava o 2º ciclo, que roda 1 s depois, vencer a verificação quando a thread do teste atrasava).
        var recoveryGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var runtime = new FakeRuntime(async (_, _) =>
        {
            if (Interlocked.Increment(ref n) <= 1) return new CycleResult(FailureKind.LldapTls, new ProcessingTally());
            await recoveryGate.Task;
            return new CycleResult(null, new ProcessingTally());
        });
        var service = Build(o, () => runtime, out var health, out _);

        await service.StartAsync(CancellationToken.None);
        await Until(() => health.Snapshot().TlsFailures == 1 && HealthFile.Read(o.HealthFile)?.State == "Degraded", "1º ciclo com falha de TLS publicado");
        Assert.Equal(("Degraded", 1L), (health.Snapshot().State, health.Snapshot().TlsFailures));
        Assert.False(HealthFile.Evaluate(HealthFile.Read(o.HealthFile), DateTimeOffset.UtcNow).Healthy);
        Assert.Null(health.Snapshot().LastSuccessfulCycleUtc); // a recuperação ainda não aconteceu

        recoveryGate.SetResult();
        await Until(() => health.Snapshot().LastSuccessfulCycleUtc is not null, "ciclo de recuperação concluído");
        await service.StopAsync(CancellationToken.None);

        Assert.Equal(1L, health.Snapshot().TlsFailures); // contou uma vez
        Assert.NotNull(health.Snapshot().LastSuccessfulCycleUtc);
    }

    [Fact]
    public async Task Parada_ordenada_a_operacao_em_andamento_tem_o_prazo_de_graca_e_so_depois_e_cancelada()
    {
        var o = new ProvisioningOptions { Enabled = true, PollIntervalSeconds = 1, ShutdownGraceSeconds = 2, HealthFile = TempHealth() };
        var started = new TaskCompletionSource();
        var hardCancelledAt = new TaskCompletionSource<DateTimeOffset>();
        var stoppingSeenAt = new TaskCompletionSource<DateTimeOffset>();
        var runtime = new FakeRuntime(async (stopping, hard) =>
        {
            started.TrySetResult();
            stopping.Register(() => stoppingSeenAt.TrySetResult(DateTimeOffset.UtcNow));
            try
            {
                await Task.Delay(Timeout.Infinite, hard); // a "operação" só termina se for cancelada à força
            }
            catch (OperationCanceledException)
            {
                hardCancelledAt.TrySetResult(DateTimeOffset.UtcNow);
            }

            return new CycleResult(null, new ProcessingTally(Processed: 1));
        });
        var service = Build(o, () => runtime, out _, out _);

        await service.StartAsync(CancellationToken.None);
        await started.Task;
        using var cts = new CancellationTokenSource();
        var stop = service.StopAsync(CancellationToken.None);
        await stop;

        var grace = (await hardCancelledAt.Task) - (await stoppingSeenAt.Task);
        Assert.InRange(grace.TotalSeconds, 1.7, 4.0); // o cancelamento forçado só veio ~2 s depois do pedido de parada
        Assert.Equal(1, runtime.Cycles); // nenhuma nova aquisição depois da parada
    }

    [Fact]
    public async Task Papel_do_banco_com_privilegio_demais_e_fatal_e_falha_de_montagem_tambem()
    {
        var saved = Environment.ExitCode;
        try
        {
            var o = new ProvisioningOptions { Enabled = true, PollIntervalSeconds = 1, HealthFile = TempHealth() };
            var s1 = Build(o, () => new FakeRuntime((_, _) => throw new OverPrivilegedRoleException("papel com privilégio demais")), out _, out var l1);
            await s1.StartAsync(CancellationToken.None);
            await Until(() => l1.Stopped, "falha fatal do papel publicada (saída 70)");
            await s1.StopAsync(CancellationToken.None);
            Assert.Equal((70, true), (Environment.ExitCode, l1.Stopped));

            var s2 = Build(o, () => throw new FileNotFoundException("/secrets/ca.crt"), out _, out var l2);
            await s2.StartAsync(CancellationToken.None);
            await Until(() => l2.Stopped, "falha de montagem publicada (saída 78)");
            await s2.StopAsync(CancellationToken.None);
            Assert.Equal((78, true), (Environment.ExitCode, l2.Stopped));
        }
        finally
        {
            Environment.ExitCode = saved;
        }
    }
}

public class ArchitectureTests
{
    private static HashSet<string> Closure(Assembly root)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var queue = new Queue<AssemblyName>([root.GetName()]);
        while (queue.Count > 0)
        {
            var n = queue.Dequeue();
            if (n.Name is null || !seen.Add(n.Name)) continue;
            try
            {
                foreach (var r in Assembly.Load(n).GetReferencedAssemblies()) queue.Enqueue(r);
            }
            catch (FileNotFoundException)
            {
            }
        }

        return seen;
    }

    [Fact]
    public void O_executavel_nao_depende_de_CPF_aplicacao_nem_de_servidor_web()
    {
        var closure = Closure(typeof(ProvisioningOptions).Assembly);
        Assert.DoesNotContain("AccessGateway.Identity.Protection", closure);
        Assert.DoesNotContain("AccessGateway.Identity.Application", closure);
        Assert.DoesNotContain(closure, n => n.StartsWith("Microsoft.AspNetCore", StringComparison.Ordinal)); // sem Kestrel: nenhuma porta
        Assert.DoesNotContain(closure, n => n.Contains("Kestrel", StringComparison.OrdinalIgnoreCase));
        Assert.Contains("Microsoft.Extensions.Hosting", closure);
    }

    [Fact]
    public void Nenhum_tipo_do_executavel_toca_CPF_e_o_worker_nunca_reenfileira_nem_decide_NotApplied()
    {
        var asm = typeof(ProvisioningOptions).Assembly;
        Assert.DoesNotContain(asm.GetTypes(), t => t.Name.Contains("Cpf", StringComparison.OrdinalIgnoreCase));
        var src = FindSrc();
        var all = string.Join('\n', Directory.EnumerateFiles(src, "*.cs").Select(File.ReadAllText));
        foreach (var banned in new[] { "RequeueAsync", "ResolveReconciliationAsync", "Identity.Protection", "ICpfProtector", "UseKestrel", "WebApplication", "MapGet", "System.Net.Sockets.TcpListener", "HttpListener" })
            Assert.False(all.Contains(banned, StringComparison.Ordinal), $"o executável não deve usar '{banned}'");
        Assert.Contains("hardStop", all); // a parada tem prazo de graça
    }

    private static string FindSrc()
    {
        for (var dir = AppContext.BaseDirectory; dir is not null; dir = Directory.GetParent(dir)?.FullName)
        {
            var candidate = Path.Combine(dir, "src", "AccessGateway.Identity.Worker");
            if (Directory.Exists(candidate)) return candidate;
        }

        throw new DirectoryNotFoundException("src/AccessGateway.Identity.Worker não encontrado");
    }
}

public class AdapterAuthTests
{
    private sealed class FailingDirectory(Exception toThrow) : ILldapDirectory
    {
        public Task<LldapUser> GetUserAsync(string userId, CancellationToken cancellationToken = default) => throw toThrow;

        public Task<IReadOnlyList<LldapUser>> ListUsersAsync(string? groupName = null, CancellationToken cancellationToken = default) => throw toThrow;

        public Task<LldapUser> CreateUserAsync(NewLldapUser user, CancellationToken cancellationToken = default) => throw toThrow;

        public Task UpdateUserAsync(string userId, LldapUserUpdate update, CancellationToken cancellationToken = default) => throw toThrow;

        public Task<IReadOnlyList<LldapGroup>> GetGroupsAsync(CancellationToken cancellationToken = default) => throw toThrow;

        public Task<ChangeResult> AddUserToGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default) => throw toThrow;

        public Task<ChangeResult> RemoveUserFromGroupAsync(string userId, string groupName, CancellationToken cancellationToken = default) => throw toThrow;

        public Task SetAttributesAsync(string userId, IReadOnlyDictionary<string, IReadOnlyList<string>> attributes, CancellationToken cancellationToken = default) => throw toThrow;

        public Task RemoveAttributesAsync(string userId, IReadOnlyCollection<string> attributeNames, CancellationToken cancellationToken = default) => throw toThrow;

        public Task<ChangeResult> RemoveAttributeValuesAsync(string userId, string attributeName, IReadOnlyCollection<string> values, CancellationToken cancellationToken = default) => throw toThrow;
    }

    private static Exception Lldap(LldapErrorKind kind)
        => (Exception)typeof(LldapException).GetConstructors(BindingFlags.NonPublic | BindingFlags.Instance)[0].Invoke([kind, "Op", WriteOutcome.NotApplicable, LldapConflictField.None, null]);

    [Theory]
    [InlineData(LldapErrorKind.InvalidCredentials)]
    [InlineData(LldapErrorKind.PermissionDenied)]
    public async Task Credencial_ou_permissao_da_conta_tecnica_nunca_vira_falha_definitiva_da_operacao(LldapErrorKind kind)
    {
        var writer = new LldapDirectoryWriter(new FailingDirectory(Lldap(kind)));
        var profile = new DirectoryProfile("ana", "Ana Ficticia", "ana@example.test", null);
        var person = Guid.NewGuid();

        var results = new[]
        {
            await writer.CreateUserAsync(new CreateDirectoryUser(person, profile, 1), default),
            await writer.UpdateUserAsync(new UpdateDirectoryUser(person, profile, 2), default),
            await writer.SetAccessStateAsync(new SetDirectoryAccess(person, AccessState.Allowed, 3), default),
        };

        Assert.All(results, r => Assert.Equal((DirectoryWriteStatus.NotExecuted, "DirectoryAuth"), (r.Status, r.Code)));
        Assert.All(results, r => Assert.Equal(ExecutionOutcome.TransientFailure, DirectoryProvisioningExecutor.Map(r).Outcome)); // transitória: nada escrito, sem falha definitiva
    }
}
