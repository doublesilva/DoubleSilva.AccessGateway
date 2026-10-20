namespace AccessGateway.Identity.Worker;

/// <summary>Seção <c>Provisioning</c>. Tudo desligado/vazio por padrão: o worker só processa com <c>Enabled=true</c> E configuração completa e válida.</summary>
public sealed class ProvisioningOptions
{
    public const string Section = "Provisioning";

    /// <summary>Desligado por padrão. Desligado: não abre conexão com o banco nem com o LLDAP, não adquire operações, não escreve em lugar algum além do arquivo de saúde.</summary>
    public bool Enabled { get; set; }

    /// <summary>Operações por ciclo (1–100).</summary>
    public int BatchSize { get; set; } = 5;

    /// <summary>Pausa entre ciclos (1–3600 s).</summary>
    public int PollIntervalSeconds { get; set; } = 30;

    /// <summary>Tempo que a operação em andamento tem para terminar depois do pedido de parada (1–300 s). Passado esse prazo, a escrita externa é interrompida e a operação fica em reconciliação.</summary>
    public int ShutdownGraceSeconds { get; set; } = 30;

    /// <summary>Duração da posse de cada operação (10–3600 s).</summary>
    public int LeaseSeconds { get; set; } = 120;

    /// <summary>Sem ciclo concluído com sucesso há este tempo ⇒ "sem progresso" (30–86400 s).</summary>
    public int StallSeconds { get; set; } = 900;

    /// <summary>Executa a reconciliação a cada ciclo: só conclui o que o diretório PROVA (Applied). NotApplied e Inconclusive nunca são resolvidos sozinhos.</summary>
    public bool Reconcile { get; set; } = true;

    public RetryOptions Retry { get; set; } = new();

    public DatabaseOptions Database { get; set; } = new();

    public LldapOptions Lldap { get; set; } = new();

    /// <summary>Arquivo de saúde (JSON sem dados pessoais) lido por <c>--healthcheck</c>; deve ficar em tmpfs. O processo não abre porta alguma.</summary>
    public string HealthFile { get; set; } = "/run/agw-worker/health.json";
}

public sealed class RetryOptions
{
    public int MaxAttempts { get; set; } = 5;

    public int InitialDelaySeconds { get; set; } = 2;

    public double Multiplier { get; set; } = 2.0;

    public int MaxDelaySeconds { get; set; } = 300;

    public double JitterRatio { get; set; } = 0.2;
}

public sealed class DatabaseOptions
{
    public string Host { get; set; } = "";

    public int Port { get; set; } = 5432;

    public string Name { get; set; } = "";

    /// <summary>Papel restrito do worker. O processo recusa iniciar se o papel for superusuário, criar papel/banco ou ler a tabela completa de identidades.</summary>
    public string Username { get; set; } = "agw_worker";

    /// <summary>Arquivo com a senha (relido a cada nova conexão: a rotação vale sem reinício).</summary>
    public string PasswordFile { get; set; } = "";

    /// <summary>Disable | Prefer | Require | VerifyFull.</summary>
    public string SslMode { get; set; } = "Prefer";
}

public sealed class LldapOptions
{
    /// <summary>Exclusivamente https://. O proxy TLS interno do LLDAP (T09.4.8).</summary>
    public string BaseUrl { get; set; } = "";

    /// <summary>Conta técnica <c>gateway-api</c>. Nunca <c>gateway-pw</c>, <c>authelia</c> ou <c>admin</c>.</summary>
    public string UserName { get; set; } = "gateway-api";

    public string PasswordFile { get; set; } = "";

    /// <summary>CA (certificado público) que o worker confia para o LLDAP. Vazio ⇒ repositório de confiança do sistema.</summary>
    public string CaFile { get; set; } = "";

    public int RequestTimeoutSeconds { get; set; } = 10;
}

/// <summary>Validação da configuração. Qualquer erro impede a inicialização (o processo termina com código ≠ 0 antes de tocar em banco ou diretório).</summary>
public static class ProvisioningOptionsValidator
{
    private static readonly string[] ForbiddenLldapAccounts = ["gateway-pw", "authelia", "admin"];
    private static readonly string[] SslModes = ["Disable", "Prefer", "Require", "VerifyFull"];

    public static IReadOnlyList<string> Validate(ProvisioningOptions o)
    {
        var errors = new List<string>();
        void Range(string key, long value, long min, long max)
        {
            if (value < min || value > max) errors.Add($"Provisioning:{key} deve estar entre {min} e {max}.");
        }

        Range("BatchSize", o.BatchSize, 1, 100);
        Range("PollIntervalSeconds", o.PollIntervalSeconds, 1, 3600);
        Range("ShutdownGraceSeconds", o.ShutdownGraceSeconds, 1, 300);
        Range("LeaseSeconds", o.LeaseSeconds, 10, 3600);
        Range("StallSeconds", o.StallSeconds, 30, 86400);
        Range("Retry:MaxAttempts", o.Retry.MaxAttempts, 1, 20);
        Range("Retry:InitialDelaySeconds", o.Retry.InitialDelaySeconds, 0, 3600);
        Range("Retry:MaxDelaySeconds", o.Retry.MaxDelaySeconds, 0, 86400);
        if (o.Retry.MaxDelaySeconds < o.Retry.InitialDelaySeconds) errors.Add("Provisioning:Retry:MaxDelaySeconds deve ser >= InitialDelaySeconds.");
        if (o.Retry.Multiplier < 1 || o.Retry.Multiplier > 10) errors.Add("Provisioning:Retry:Multiplier deve estar entre 1 e 10.");
        if (o.Retry.JitterRatio < 0 || o.Retry.JitterRatio > 1) errors.Add("Provisioning:Retry:JitterRatio deve estar entre 0 e 1.");
        if (string.IsNullOrWhiteSpace(o.HealthFile) || !Path.IsPathRooted(o.HealthFile)) errors.Add("Provisioning:HealthFile deve ser um caminho absoluto.");

        if (!o.Enabled) return errors; // desligado: o resto da configuração não é usado

        // ativação explícita: exige banco e LLDAP completos
        if (string.IsNullOrWhiteSpace(o.Database.Host)) errors.Add("Provisioning:Database:Host é obrigatório com Enabled=true.");
        if (string.IsNullOrWhiteSpace(o.Database.Name)) errors.Add("Provisioning:Database:Name é obrigatório com Enabled=true.");
        Range("Database:Port", o.Database.Port, 1, 65535);
        if (string.IsNullOrWhiteSpace(o.Database.Username)) errors.Add("Provisioning:Database:Username é obrigatório com Enabled=true.");
        if (string.IsNullOrWhiteSpace(o.Database.PasswordFile) || !Path.IsPathRooted(o.Database.PasswordFile)) errors.Add("Provisioning:Database:PasswordFile deve ser um caminho absoluto com Enabled=true.");
        if (!SslModes.Contains(o.Database.SslMode, StringComparer.OrdinalIgnoreCase)) errors.Add($"Provisioning:Database:SslMode deve ser um de: {string.Join(", ", SslModes)}.");

        if (!Uri.TryCreate(o.Lldap.BaseUrl, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) errors.Add("Provisioning:Lldap:BaseUrl deve ser uma URL https:// absoluta.");
        if (string.IsNullOrWhiteSpace(o.Lldap.UserName)) errors.Add("Provisioning:Lldap:UserName é obrigatório com Enabled=true.");
        else if (ForbiddenLldapAccounts.Contains(o.Lldap.UserName, StringComparer.OrdinalIgnoreCase)) errors.Add("Provisioning:Lldap:UserName não pode ser gateway-pw, authelia nem admin (o worker usa somente gateway-api).");
        if (string.IsNullOrWhiteSpace(o.Lldap.PasswordFile) || !Path.IsPathRooted(o.Lldap.PasswordFile)) errors.Add("Provisioning:Lldap:PasswordFile deve ser um caminho absoluto com Enabled=true.");
        if (!string.IsNullOrWhiteSpace(o.Lldap.CaFile) && !Path.IsPathRooted(o.Lldap.CaFile)) errors.Add("Provisioning:Lldap:CaFile deve ser um caminho absoluto.");
        Range("Lldap:RequestTimeoutSeconds", o.Lldap.RequestTimeoutSeconds, 1, 120);
        if (o.Lldap.RequestTimeoutSeconds >= o.LeaseSeconds) errors.Add("Provisioning:Lldap:RequestTimeoutSeconds deve ser menor que LeaseSeconds.");
        return errors;
    }
}
