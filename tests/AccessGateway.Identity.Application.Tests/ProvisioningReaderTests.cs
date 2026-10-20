using System.Reflection;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;

namespace AccessGateway.Identity.Application.Tests;

internal sealed class StubIdentityReader(Func<Guid, Task<ProvisioningIdentity?>> get) : IProvisioningIdentityReader
{
    public int Calls;

    public Task<ProvisioningIdentity?> GetAsync(Guid personId, CancellationToken cancellationToken = default)
    {
        Interlocked.Increment(ref Calls);
        return get(personId);
    }
}

/// <summary>T09.5.16 — o processador e o reconciliador dependem só do leitor segregado e distinguem "inexistente" de "falha de leitura".</summary>
public class ProvisioningReaderTests
{
    private static readonly RetryPolicy Policy = new() { MaxAttempts = 3, InitialDelay = TimeSpan.FromSeconds(1), MaxDelay = TimeSpan.FromSeconds(3) };

    [PgFact]
    public async Task Identidade_inexistente_e_falha_definitiva_e_falha_de_leitura_e_transitoria_sem_vazar_a_mensagem()
    {
        await using var lab = await Lab.CreateAsync();
        var queue = new ProvisioningStore(lab.DataSource);
        var executor = new FakeExecutor();
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var log = new RecordingLog();

        var missing = new ProvisioningProcessor(queue, new StubIdentityReader(_ => Task.FromResult<ProvisioningIdentity?>(null)), executor, new ProvisioningProcessorOptions { Retry = Policy }, null, new FixedJitter(0.5), log);
        var first = (await missing.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.Failed, "IdentityNotFound"), (first.Result, first.Code));
        Assert.Empty(executor.Calls); // nada foi enviado ao executor sem a identidade

        var op = (await queue.GetAsync(first.OperationId))!;
        await queue.RequeueAsync(op.OperationId, op.Version, TimeSpan.Zero);
        var failing = new ProvisioningProcessor(queue, new StubIdentityReader(_ => throw new InvalidOperationException("senha=hunter2 cpf 52998224725")), executor, new ProvisioningProcessorOptions { Retry = Policy }, null, new FixedJitter(0.5), log);
        var second = (await failing.ProcessNextAsync())!;
        Assert.Equal((ProcessingResult.RetryScheduled, "IdentityReadFailed"), (second.Result, second.Code));
        Assert.Empty(executor.Calls);
        var dump = await lab.ScalarAsync<string>("SELECT string_agg(row_to_json(p)::text, ' ') FROM identity.provisioning_operations p");
        Assert.DoesNotContain("hunter2", dump + string.Join(' ', log.Events.Select(e => e.ToString())));
        Assert.NotEqual(Guid.Empty, v.PersonId);
    }

    [PgFact]
    public async Task Reconciliador_sem_identidade_ou_com_leitura_falha_fica_inconclusivo_e_nao_consulta_o_diretorio()
    {
        await using var lab = await Lab.CreateAsync();
        var queue = new ProvisioningStore(lab.DataSource);
        var v = (await lab.Service.CreateAsync(Data.Command())).Value;
        var lease = (await queue.AcquireNextAsync(TimeSpan.FromMinutes(1)))!;
        await queue.MarkUnknownAsync(lease, "Timeout");
        var directory = new FakeDirectoryReader(new InMemoryDirectory());

        var none = new ReconciliationProcessor(queue, new StubIdentityReader(_ => Task.FromResult<ProvisioningIdentity?>(null)), directory);
        var failing = new ReconciliationProcessor(queue, new StubIdentityReader(_ => throw new TimeoutException("detalhe interno")), directory);

        var r1 = await none.ReconcileAsync(lease.Operation.OperationId);
        var r2 = await failing.ReconcileAsync(lease.Operation.OperationId);
        Assert.Equal(("IdentityNotFound", ReconciliationResult.StillRequired, ReconciliationDecision.Inconclusive), (r1.Code, r1.Result, r1.Decision));
        Assert.Equal(("IdentityReadFailed", ReconciliationResult.StillRequired), (r2.Code, r2.Result));
        Assert.Equal(0, directory.Reads); // sem identidade não se avalia o diretório
        Assert.Equal(ProvisioningState.ReconciliationRequired, (await queue.GetAsync(lease.Operation.OperationId))!.State);
        Assert.NotEqual(Guid.Empty, v.PersonId);
    }

    [Fact]
    public void Processador_e_reconciliador_nao_aceitam_mais_o_servico_de_identidades()
    {
        foreach (var t in new[] { typeof(ProvisioningProcessor), typeof(ReconciliationProcessor) })
        {
            var parameters = t.GetConstructors().Single().GetParameters().Select(p => p.ParameterType).ToList();
            Assert.Contains(typeof(IProvisioningIdentityReader), parameters);
            Assert.DoesNotContain(typeof(IIdentityService), parameters);
        }

        Assert.DoesNotContain(typeof(ProvisioningWork).GetProperties(), p => p.PropertyType == typeof(IdentityView));
        Assert.Equal(typeof(ProvisioningIdentity), typeof(ProvisioningWork).GetProperty("Identity")!.PropertyType);
        Assert.Equal(typeof(ProvisioningIdentity), typeof(DirectoryLookup).GetProperty("Identity")!.PropertyType);
    }

    [Fact]
    public void Controle_negativo_a_camada_de_aplicacao_depende_da_protecao_do_CPF_e_o_provisionamento_nao()
    {
        static HashSet<string> Closure(Assembly root)
        {
            var seen = new HashSet<string>();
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

        Assert.Contains("AccessGateway.Identity.Protection", Closure(typeof(IdentityService).Assembly)); // o detector enxerga a dependência quando ela existe
        Assert.DoesNotContain("AccessGateway.Identity.Protection", Closure(typeof(ProvisioningProcessor).Assembly));
        Assert.DoesNotContain("AccessGateway.Identity.Application", Closure(typeof(ProvisioningProcessor).Assembly));
    }
}
