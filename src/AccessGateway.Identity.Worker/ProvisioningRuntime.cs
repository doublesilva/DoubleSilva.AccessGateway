using System.Security.Cryptography.X509Certificates;
using System.Net.Security;
using AccessGateway.Identity.Application.Provisioning;
using AccessGateway.Identity.Persistence;
using AccessGateway.Identity.Provisioning.Lldap;
using AccessGateway.Lldap;
using Microsoft.Extensions.Logging;
using Npgsql;

namespace AccessGateway.Identity.Worker;

/// <summary>Resultado de um ciclo: contagens e, se a infraestrutura falhou, a categoria (sem texto).</summary>
internal sealed record CycleResult(FailureKind? Failure, ProcessingTally Tally);

/// <summary>Um ciclo de trabalho. Separado do serviço hospedado para que a política de ativação/parada seja testável sem banco nem diretório.</summary>
internal interface IWorkerRuntime : IAsyncDisposable
{
    /// <param name="stopping">Pedido de parada: nenhuma nova aquisição depois dele.</param>
    /// <param name="hardStop">Só é cancelado depois do prazo de graça: interrompe a operação em andamento (que então fica em reconciliação).</param>
    Task<CycleResult> RunCycleAsync(CancellationToken stopping, CancellationToken hardStop);
}

/// <summary>O papel do banco tem mais privilégio que o permitido ao worker: erro de configuração FATAL (o processo não roda).</summary>
internal sealed class OverPrivilegedRoleException(string message) : Exception(message);

/// <summary>
/// Composição REAL (só criada com Enabled=true): PostgreSQL com o papel restrito, GraphQL HTTPS do LLDAP com a conta gateway-api, processador e reconciliador
/// existentes. A lógica de processamento NÃO é recriada aqui: este tipo só monta, protege (sonda e autoverificação) e conta.
/// </summary>
internal sealed class ProvisioningRuntime : IWorkerRuntime
{
    private readonly ProvisioningOptions _options;
    private readonly ILogger _logger;
    private readonly NpgsqlDataSource _dataSource;
    private readonly LldapDirectory _directory;
    private readonly ProvisioningStore _store;
    private readonly ProvisioningProcessor _processor;
    private readonly ReconciliationProcessor _reconciler;
    private readonly X509Certificate2? _ca;
    private bool _initialized;

    public ProvisioningRuntime(ProvisioningOptions options, ILogger logger, TimeProvider clock)
    {
        _options = options;
        _logger = logger;
        var db = options.Database;
        var csb = new NpgsqlConnectionStringBuilder
        {
            Host = db.Host, Port = db.Port, Database = db.Name, Username = db.Username, ApplicationName = "agw-worker", Pooling = true, MaxPoolSize = 4, Timeout = 10, CommandTimeout = 30,
            SslMode = Enum.Parse<SslMode>(db.SslMode, ignoreCase: true), GssEncryptionMode = GssEncryptionMode.Disable, // sem Kerberos: evita procurar libgssapi na imagem
        };
        var builder = new NpgsqlDataSourceBuilder(csb.ConnectionString);
        // a senha é relida do arquivo a cada nova conexão: a rotação vale sem reinício e a senha nunca fica na cadeia de conexão
        builder.UsePasswordProvider(_ => File.ReadAllText(db.PasswordFile).Trim(), (_, _) => new ValueTask<string>(File.ReadAllText(db.PasswordFile).Trim()));
        _dataSource = builder.Build();
        _store = new ProvisioningStore(_dataSource);
        var identities = new StoreProvisioningIdentityReader(new ProvisioningIdentityStore(_dataSource));

        var handler = LldapHttp.CreateHandler();
        if (!string.IsNullOrWhiteSpace(options.Lldap.CaFile))
        {
            _ca = X509CertificateLoader.LoadCertificateFromFile(options.Lldap.CaFile);
            var policy = new X509ChainPolicy { TrustMode = X509ChainTrustMode.CustomRootTrust, RevocationMode = X509RevocationMode.NoCheck };
            policy.CustomTrustStore.Add(_ca);
            handler.SslOptions = new SslClientAuthenticationOptions { CertificateChainPolicy = policy }; // validação normal, só com a CA configurada (nunca "aceitar tudo")
        }

        _directory = new LldapDirectory(LldapHttp.Create(handler), new LldapGraphQlOptions
        {
            BaseUri = new Uri(options.Lldap.BaseUrl),
            UserName = options.Lldap.UserName,
            Password = new FileSecretSource(options.Lldap.PasswordFile),
            RequestTimeout = TimeSpan.FromSeconds(options.Lldap.RequestTimeoutSeconds),
        }, clock);

        var log = new LoggerProvisioningLog(logger);
        var retry = new RetryPolicy
        {
            MaxAttempts = options.Retry.MaxAttempts, InitialDelay = TimeSpan.FromSeconds(options.Retry.InitialDelaySeconds), Multiplier = options.Retry.Multiplier,
            MaxDelay = TimeSpan.FromSeconds(options.Retry.MaxDelaySeconds), JitterRatio = options.Retry.JitterRatio,
        };
        _processor = new ProvisioningProcessor(_store, identities, new DirectoryProvisioningExecutor(new LldapDirectoryWriter(_directory)),
            new ProvisioningProcessorOptions { Retry = retry, LeaseDuration = TimeSpan.FromSeconds(options.LeaseSeconds) }, clock, null, log);
        _reconciler = new ReconciliationProcessor(_store, identities, new LldapDirectoryReader(_directory), new ReconciliationOptions { ReadTimeout = TimeSpan.FromSeconds(options.Lldap.RequestTimeoutSeconds) }, log);
    }

    public async Task<CycleResult> RunCycleAsync(CancellationToken stopping, CancellationToken hardStop)
    {
        int processed = 0, succeeded = 0, retry = 0, failed = 0, exhausted = 0, rr = 0, leaseLost = 0, reconciled = 0, awaiting = 0, still = 0;
        var reconcileRan = false;
        ProcessingTally Tally() => new(processed, succeeded, retry, failed, exhausted, rr, leaseLost, reconciled, awaiting, still, reconcileRan);
        try
        {
            if (!_initialized) await InitializeAsync(hardStop);

            // Sonda ANTES de adquirir: se a credencial, o TLS ou o diretório falham, nenhuma operação é adquirida (não gasta tentativas nem fica "Failed" por erro de configuração).
            await _directory.GetGroupsAsync(hardStop);

            for (var i = 0; i < _options.BatchSize && !stopping.IsCancellationRequested; i++)
            {
                var outcome = await _processor.ProcessNextAsync(hardStop);
                if (outcome is null) break;
                processed++;
                switch (outcome.Result)
                {
                    case ProcessingResult.Succeeded: succeeded++; break;
                    case ProcessingResult.RetryScheduled: retry++; break;
                    case ProcessingResult.Failed: failed++; break;
                    case ProcessingResult.RetriesExhausted: exhausted++; break;
                    case ProcessingResult.ReconciliationRequired: rr++; break;
                    case ProcessingResult.LeaseLost: leaseLost++; break;
                }
            }

            if (_options.Reconcile && !stopping.IsCancellationRequested)
            {
                // Aplica SÓ o que o diretório prova (Applied). NotApplied e Inconclusive ficam como estão; o worker NUNCA reenfileira.
                var reports = await _reconciler.ReconcileAllAsync(Math.Max(_options.BatchSize, 1), hardStop);
                reconcileRan = true;
                reconciled = reports.Count(r => r.Result == ReconciliationResult.Concluded);
                awaiting = reports.Count(r => r.Result == ReconciliationResult.AwaitingRequeueDecision);
                still = reports.Count(r => r.Result == ReconciliationResult.StillRequired);
            }

            return new CycleResult(null, Tally());
        }
        catch (OverPrivilegedRoleException)
        {
            throw;
        }
        catch (OperationCanceledException) when (hardStop.IsCancellationRequested)
        {
            return new CycleResult(null, Tally()); // parada forçada: a operação em curso (se houve) já ficou em reconciliação pelo processador
        }
        catch (Exception e)
        {
            var kind = FailureClassifier.Classify(e);
            _logger.LogWarning("cycle-failed category={Category} exception={ExceptionType}", kind, e.GetType().Name); // nunca a mensagem
            return new CycleResult(kind, Tally());
        }
    }

    private async Task InitializeAsync(CancellationToken ct)
    {
        await using (var conn = await _dataSource.OpenConnectionAsync(ct))
        await using (var cmd = new NpgsqlCommand(
                         """
                         SELECT (r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls),
                                has_table_privilege(current_user, 'identity.identities', 'SELECT') OR has_table_privilege(current_user, 'identity.identities', 'UPDATE')
                                  OR has_table_privilege(current_user, 'identity.identities', 'INSERT'),
                                has_table_privilege(current_user, 'identity.provisioning_operations', 'INSERT') OR has_table_privilege(current_user, 'identity.provisioning_operations', 'DELETE'),
                                has_table_privilege(current_user, 'identity.identities_for_directory', 'SELECT')
                         FROM pg_roles r WHERE r.rolname = current_user
                         """, conn))
        await using (var reader = await cmd.ExecuteReaderAsync(ct))
        {
            if (!await reader.ReadAsync(ct)) throw new OverPrivilegedRoleException("papel do banco não encontrado");
            if (reader.GetBoolean(0)) throw new OverPrivilegedRoleException("o papel do banco é superusuário/cria papel/cria banco/replica");
            if (reader.GetBoolean(1)) throw new OverPrivilegedRoleException("o papel do banco acessa a tabela completa de identidades (deveria ler só a visão sem CPF)");
            if (reader.GetBoolean(2)) throw new OverPrivilegedRoleException("o papel do banco insere/apaga operações da outbox (privilégio de API)");
            if (!reader.GetBoolean(3)) throw new PostgresException("sem acesso à visão de identidades", "ERROR", "ERROR", PostgresErrorCodes.InsufficientPrivilege);
        }

        // Tratamento conservador existente: posse vencida ⇒ ReconciliationRequired (nunca Pending). O worker NUNCA reenfileira.
        var recovered = await _store.RecoverExpiredAsync(ct);
        _logger.LogInformation("startup recovered-expired-leases={Count}", recovered.Count);
        _initialized = true;
    }

    public ValueTask DisposeAsync()
    {
        _directory.Dispose();
        _ca?.Dispose();
        return _dataSource.DisposeAsync();
    }
}

/// <summary>Eventos de log SEM dados pessoais (só ids, tipo, tentativa e código) → ILogger.</summary>
internal sealed class LoggerProvisioningLog(ILogger logger) : IProvisioningLog
{
    public void Write(ProvisioningLogEvent e)
        => logger.LogInformation("provisioning event={Event} operation={OperationId} kind={Kind} attempt={Attempt} code={Code}", e.Event, e.OperationId, e.Kind, e.Attempt, e.Code ?? "-");
}
