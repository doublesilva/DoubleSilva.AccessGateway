using Microsoft.Extensions.Options;

namespace AccessGateway.Admin.Api;

/// <summary>Seção <c>AdminApi</c>. Sem valores padrão que abram acesso: o que falta ou é inválido impede a API de iniciar (falha fechada).</summary>
public sealed class AdminApiOptions
{
    public const string Section = "AdminApi";

    /// <summary>Papel do banco da API de consulta (único aceito): leitura apenas, sem CPF (T09.6.2).</summary>
    public const string RequiredDatabaseRole = "agw_api_ro";

    /// <summary>Papel do banco do caminho de ESCRITA (POST): lê/grava identidades e registra intenções; nunca usado pelos GET.</summary>
    public const string WriteDatabaseRole = "agw_api";

    /// <summary>Papel do banco da aceitação PÚBLICA de convites (T09.7.2): lê o convite pelo hash, consome-o e cria a identidade; nada mais.</summary>
    public const string AcceptDatabaseRole = "agw_invite";

    /// <summary>Papel do banco da consulta de autorização (T09.9.2): lê SOMENTE a visão de decisão; nunca o papel da administração.</summary>
    public const string AuthorizationReaderRole = "agw_authz";

    /// <summary>Consulta de autorização efetiva para aplicações consumidoras (T09.9.2): audience própria, clientes permitidos e conexão somente leitura.</summary>
    public ResourceAuthorizationOptions ResourceAuthorization { get; set; } = new();

    public sealed class ResourceAuthorizationOptions
    {
        /// <summary>Audience do access token aceito pelo endpoint de autorização (≠ da audience administrativa). Padrão <c>accessgateway-authorization</c>.</summary>
        public string Audience { get; set; } = "accessgateway-authorization";

        /// <summary>Clientes OIDC (<c>client_id</c> do Authelia) autorizados a consultar. Obrigatório: ter qualquer JWT do Authelia não basta.</summary>
        public List<string> AllowedClientIds { get; set; } = [];

        /// <summary>Conexão somente leitura (agw_authz), com arquivo de senha PRÓPRIO.</summary>
        public DatabaseOptions Database { get; set; } = new();
    }

    /// <summary>Perfil compartilhado do usuário autenticado (<c>/api/me</c>, T09.10.8). Sem clientes configurados o recurso fica DESLIGADO (toda chamada responde 403).</summary>
    public ProfileOptions Profile { get; set; } = new();

    public sealed class ProfileOptions
    {
        public const string AttributeCpf = "cpf";

        public const string AttributeCpfWrite = "cpf:write";

        /// <summary>Audience do access token aceito por <c>/api/me</c> (≠ da administrativa e ≠ da de autorização: um token emitido para outra audiência nunca é reaproveitado). Padrão <c>accessgateway-profile</c>.</summary>
        public string Audience { get; set; } = "accessgateway-profile";

        /// <summary>Clientes OIDC (<c>client_id</c> do Authelia) autorizados e os atributos de cada um. Sem o atributo <c>cpf</c> o campo nunca é devolvido; <c>cpf:write</c> permite cadastrar o CPF do próprio usuário.</summary>
        public List<ProfileClientOptions> Clients { get; set; } = [];

        public bool Enabled => Clients.Count > 0;
    }

    public sealed class ProfileClientOptions
    {
        public string ClientId { get; set; } = "";

        public List<string> Attributes { get; set; } = [];
    }

    /// <summary>Conexão da aceitação pública (agw_invite), com arquivo de senha PRÓPRIO.</summary>
    public DatabaseOptions AcceptDatabase { get; set; } = new();

    public TokenOptions Authentication { get; set; } = new();

    public PolicyOptions Authorization { get; set; } = new();

    public DatabaseOptions Database { get; set; } = new();

    /// <summary>Conexão de escrita (agw_api), com arquivo de senha PRÓPRIO.</summary>
    public DatabaseOptions WriteDatabase { get; set; } = new();

    /// <summary>Chaves de CPF (arquivos protegidos): carregadas só para o caminho de escrita.</summary>
    public CpfOptions Cpf { get; set; } = new();

    /// <summary>Limite de frequência (T09.6.10): janela fixa por administrador (<c>iss</c>+<c>sub</c>), em memória, sem fila.</summary>
    public RateLimitOptions RateLimiting { get; set; } = new();

    /// <summary>Chave própria da idempotência do cadastro (T09.6.11): arquivo protegido, distinto das chaves do CPF.</summary>
    public IdempotencyOptions Idempotency { get; set; } = new();

    /// <summary>Convites administrativos (T09.7.1): limites de validade e de emissão por destinatário.</summary>
    public InvitationOptions Invitations { get; set; } = new();

    /// <summary>Senha inicial de identidade convidada (T09.7.3): validade da credencial e conexão LDAPS da conta técnica gateway-pw.</summary>
    public PasswordSetupOptions PasswordSetup { get; set; } = new();

    public sealed class PasswordSetupOptions
    {
        /// <summary>Validade da credencial de definição de senha, em horas (1–72). Padrão 24.</summary>
        public int ValidityHours { get; set; } = 24;

        /// <summary>Tamanho mínimo da senha (8–128). Padrão 12. O LLDAP não impõe tamanho; a política é desta API.</summary>
        public int MinPasswordLength { get; set; } = 12;

        /// <summary>Tamanho máximo da senha em caracteres (MinPasswordLength–256). Padrão 128.</summary>
        public int MaxPasswordLength { get; set; } = 128;

        /// <summary>LDAP do LLDAP. Vazio ⇒ a definição de senha responde 503 sem reservar a autorização (a aceitação continua funcionando).</summary>
        public string Host { get; set; } = "";

        public int Port { get; set; } = 636;

        public string BaseDn { get; set; } = "";

        /// <summary>Conta técnica (gateway-pw, grupo lldap_password_manager). Nunca uma conta administrativa.</summary>
        public string UserName { get; set; } = "gateway-pw";

        public string PasswordFile { get; set; } = "";

        /// <summary>LDAPS com certificado validado. Só <c>false</c> junto de AllowInsecureTransport (laboratório).</summary>
        public bool UseTls { get; set; } = true;

        public bool AllowInsecureTransport { get; set; }

        public int TimeoutSeconds { get; set; } = 10;

        public bool Configured => !string.IsNullOrWhiteSpace(Host);
    }

    public sealed class InvitationOptions
    {
        /// <summary>Validade mínima em horas (1–720). Padrão 1.</summary>
        public int MinValidityHours { get; set; } = 1;

        /// <summary>Validade usada quando o pedido não informa (entre mínimo e máximo). Padrão 72.</summary>
        public int DefaultValidityHours { get; set; } = 72;

        /// <summary>Validade máxima em horas (até 720). Padrão 168 (7 dias).</summary>
        public int MaxValidityHours { get; set; } = 168;

        /// <summary>Convites que podem ser CRIADOS para o mesmo e-mail em 24 horas (1–50). Padrão 5.</summary>
        public int MaxPerEmailPerDay { get; set; } = 5;
    }

    public sealed class IdempotencyOptions
    {
        public string HmacKeyFile { get; set; } = "";
    }

    public sealed class RateLimitOptions
    {
        /// <summary>Consultas (GET) por janela e por administrador (1–100 000). Padrão 120/min.</summary>
        public int ReadPermitLimit { get; set; } = 120;

        /// <summary>Comandos (POST/PUT) por janela e por administrador (1–100 000). Padrão 20/min.</summary>
        public int WritePermitLimit { get; set; } = 20;

        /// <summary>Tamanho da janela fixa em segundos (1–3600). Padrão 60.</summary>
        public int WindowSeconds { get; set; } = 60;

        /// <summary>Máximo de partições (administradores × política) mantidas em memória (10–100 000). Padrão 1000.</summary>
        public int MaxPartitions { get; set; } = 1000;

        /// <summary>Tentativas de aceitação de convite por origem (IP) por janela (1–100 000). Padrão 10/min.</summary>
        public int AcceptPermitLimit { get; set; } = 10;

        /// <summary>Tentativas de aceitação de convite no TOTAL (todas as origens) por janela (1–100 000). Padrão 60/min.</summary>
        public int AcceptGlobalPermitLimit { get; set; } = 60;
    }

    public sealed class TokenOptions
    {
        /// <summary>Emissor (issuer) exato dos tokens, por exemplo a URL pública do Authelia. HTTPS obrigatório.</summary>
        public string Issuer { get; set; } = "";

        /// <summary>Audiência EXCLUSIVA desta API. Tokens de outros clientes/APIs não a contêm e são recusados.</summary>
        public string Audience { get; set; } = "";

        /// <summary>Endereço dos metadados OIDC (para obter as chaves de assinatura). Padrão: <c>{Issuer}/.well-known/openid-configuration</c>.</summary>
        public string? MetadataAddress { get; set; }

        /// <summary>Exige HTTPS nos metadados. Só pode ser <c>false</c> com <see cref="AllowInsecureMetadata"/> (laboratório).</summary>
        public bool RequireHttpsMetadata { get; set; } = true;

        /// <summary>Confirmação explícita e separada para aceitar metadados sem HTTPS (rede de laboratório). Nunca em produção.</summary>
        public bool AllowInsecureMetadata { get; set; }

        /// <summary>Tolerância de relógio (0–120 s).</summary>
        public int ClockSkewSeconds { get; set; } = 30;
    }

    public sealed class PolicyOptions
    {
        /// <summary>Grupo que concede a política <c>AccessGateway.Admin</c>. Deliberadamente NÃO é <c>home-admin</c>.</summary>
        public string AdminGroup { get; set; } = "gateway-admin";

        /// <summary>Nome da claim com os grupos no token de acesso.</summary>
        public string GroupsClaim { get; set; } = "groups";
    }

    public sealed class CpfOptions
    {
        public string EncryptionKeysDirectory { get; set; } = "";

        public string ActiveKeyId { get; set; } = "";

        public string HmacKeyFile { get; set; } = "";

        /// <summary>Em Unix, recusa chave com permissão para grupo/outros (padrão). Só desligar com secrets montados por contêiner isolado.</summary>
        public bool RequireRestrictedFileModes { get; set; } = true;
    }

    public sealed class DatabaseOptions
    {
        public string Host { get; set; } = "";

        public int Port { get; set; } = 5432;

        public string Name { get; set; } = "";

        public string Username { get; set; } = "";

        /// <summary>Arquivo protegido com a senha do papel (relido a cada nova conexão). A senha nunca fica em configuração, cadeia de conexão ou log.</summary>
        public string PasswordFile { get; set; } = "";

        public string SslMode { get; set; } = "VerifyFull";
    }
}

public sealed class AdminApiOptionsValidator : IValidateOptions<AdminApiOptions>
{
    public ValidateOptionsResult Validate(string? name, AdminApiOptions o)
    {
        var errors = new List<string>(); // só nomes de campos: nunca valores
        var a = o.Authentication;
        if (!Uri.TryCreate(a.Issuer, UriKind.Absolute, out var issuer) || issuer.Scheme != Uri.UriSchemeHttps) errors.Add("Authentication:Issuer deve ser uma URL https");
        if (string.IsNullOrWhiteSpace(a.Audience)) errors.Add("Authentication:Audience é obrigatório");
        if (a.MetadataAddress is not null && !Uri.TryCreate(a.MetadataAddress, UriKind.Absolute, out _)) errors.Add("Authentication:MetadataAddress inválido");
        if (!a.RequireHttpsMetadata && !a.AllowInsecureMetadata) errors.Add("Authentication:RequireHttpsMetadata=false exige AllowInsecureMetadata=true (apenas laboratório)");
        if (a.RequireHttpsMetadata && !(a.MetadataAddress is null || a.MetadataAddress.StartsWith("https://", StringComparison.Ordinal))) errors.Add("Authentication:MetadataAddress deve ser https");
        if (a.ClockSkewSeconds is < 0 or > 120) errors.Add("Authentication:ClockSkewSeconds fora de 0–120");

        var z = o.Authorization;
        if (string.IsNullOrWhiteSpace(z.AdminGroup)) errors.Add("Authorization:AdminGroup é obrigatório");
        else if (string.Equals(z.AdminGroup, "home-admin", StringComparison.OrdinalIgnoreCase)) errors.Add("Authorization:AdminGroup não pode ser home-admin (administração do Gateway é separada)");
        if (string.IsNullOrWhiteSpace(z.GroupsClaim)) errors.Add("Authorization:GroupsClaim é obrigatório");

        Db("Database", o.Database, AdminApiOptions.RequiredDatabaseRole);
        Db("WriteDatabase", o.WriteDatabase, AdminApiOptions.WriteDatabaseRole);
        Db("AcceptDatabase", o.AcceptDatabase, AdminApiOptions.AcceptDatabaseRole);
        if (!string.IsNullOrWhiteSpace(o.AcceptDatabase.PasswordFile) && (string.Equals(Path.GetFullPath(o.AcceptDatabase.PasswordFile), Path.GetFullPath(string.IsNullOrWhiteSpace(o.Database.PasswordFile) ? "." : o.Database.PasswordFile), StringComparison.Ordinal)
            || string.Equals(Path.GetFullPath(o.AcceptDatabase.PasswordFile), Path.GetFullPath(string.IsNullOrWhiteSpace(o.WriteDatabase.PasswordFile) ? "." : o.WriteDatabase.PasswordFile), StringComparison.Ordinal)))
            errors.Add("AcceptDatabase deve usar arquivo de senha próprio");
        if (!string.IsNullOrWhiteSpace(o.Database.PasswordFile) && string.Equals(Path.GetFullPath(o.Database.PasswordFile), Path.GetFullPath(string.IsNullOrWhiteSpace(o.WriteDatabase.PasswordFile) ? "." : o.WriteDatabase.PasswordFile), StringComparison.Ordinal))
            errors.Add("Database e WriteDatabase devem usar arquivos de senha distintos");

        var ra = o.ResourceAuthorization;
        if (string.IsNullOrWhiteSpace(ra.Audience)) errors.Add("ResourceAuthorization:Audience é obrigatório");
        else if (string.Equals(ra.Audience, o.Authentication.Audience, StringComparison.Ordinal)) errors.Add("ResourceAuthorization:Audience deve ser diferente da audience administrativa");
        if (ra.AllowedClientIds.Count == 0) errors.Add("ResourceAuthorization:AllowedClientIds deve ter ao menos um cliente");
        if (ra.AllowedClientIds.Any(c => !System.Text.RegularExpressions.Regex.IsMatch(c ?? "", "^[A-Za-z0-9._-]{1,64}$"))) errors.Add("ResourceAuthorization:AllowedClientIds contém identificador inválido");
        Db("ResourceAuthorization:Database", ra.Database, AdminApiOptions.AuthorizationReaderRole);
        var others = new[] { o.Database.PasswordFile, o.WriteDatabase.PasswordFile, o.AcceptDatabase.PasswordFile };
        if (!string.IsNullOrWhiteSpace(ra.Database.PasswordFile) && others.Any(x => !string.IsNullOrWhiteSpace(x) && string.Equals(Path.GetFullPath(x), Path.GetFullPath(ra.Database.PasswordFile), StringComparison.Ordinal)))
            errors.Add("ResourceAuthorization:Database deve usar arquivo de senha próprio");

        var pf = o.Profile;
        if (pf.Enabled)
        {
            if (string.IsNullOrWhiteSpace(pf.Audience)) errors.Add("Profile:Audience é obrigatório");
            else if (string.Equals(pf.Audience, o.Authentication.Audience, StringComparison.Ordinal) || string.Equals(pf.Audience, ra.Audience, StringComparison.Ordinal))
                errors.Add("Profile:Audience deve ser diferente das audiences administrativa e de autorização");
            if (pf.Clients.Any(c => !System.Text.RegularExpressions.Regex.IsMatch(c?.ClientId ?? "", "^[A-Za-z0-9._-]{1,64}$"))) errors.Add("Profile:Clients contém ClientId inválido");
            if (pf.Clients.Where(c => c is not null).GroupBy(c => c.ClientId, StringComparer.Ordinal).Any(g => g.Count() > 1)) errors.Add("Profile:Clients contém ClientId repetido");
            if (pf.Clients.Any(c => c is null || c.Attributes is null || c.Attributes.Any(x => x is not (AdminApiOptions.ProfileOptions.AttributeCpf or AdminApiOptions.ProfileOptions.AttributeCpfWrite)))) errors.Add("Profile:Clients contém atributo desconhecido (permitidos: cpf, cpf:write)");
            if (pf.Clients.Any(c => c?.Attributes is not null && c.Attributes.Contains(AdminApiOptions.ProfileOptions.AttributeCpfWrite) && !c.Attributes.Contains(AdminApiOptions.ProfileOptions.AttributeCpf))) errors.Add("Profile:Clients: cpf:write exige também cpf");
        }

        var idem = o.Idempotency;
        if (string.IsNullOrWhiteSpace(idem.HmacKeyFile) || !File.Exists(idem.HmacKeyFile)) errors.Add("Idempotency:HmacKeyFile ausente ou inexistente");
        else if (!string.IsNullOrWhiteSpace(o.Cpf.HmacKeyFile) && string.Equals(Path.GetFullPath(idem.HmacKeyFile), Path.GetFullPath(o.Cpf.HmacKeyFile), StringComparison.Ordinal)) errors.Add("Idempotency:HmacKeyFile não pode ser o mesmo arquivo da chave HMAC do CPF");

        var inv = o.Invitations;
        if (inv.MinValidityHours < 1 || inv.MaxValidityHours > 720 || inv.MinValidityHours > inv.MaxValidityHours || inv.DefaultValidityHours < inv.MinValidityHours || inv.DefaultValidityHours > inv.MaxValidityHours)
            errors.Add("Invitations: validade inválida (1 ≤ mínimo ≤ padrão ≤ máximo ≤ 720 horas)");
        if (inv.MaxPerEmailPerDay is < 1 or > 50) errors.Add("Invitations:MaxPerEmailPerDay fora de 1–50");

        var ps = o.PasswordSetup;
        if (ps.ValidityHours is < 1 or > 72) errors.Add("PasswordSetup:ValidityHours fora de 1–72");
        if (ps.MinPasswordLength is < 8 or > 128 || ps.MaxPasswordLength < ps.MinPasswordLength || ps.MaxPasswordLength > 256) errors.Add("PasswordSetup: tamanho de senha inválido (8 ≤ mínimo ≤ máximo ≤ 256)");
        if (ps.Configured)
        {
            if (ps.Port is < 1 or > 65535) errors.Add("PasswordSetup:Port inválido");
            if (string.IsNullOrWhiteSpace(ps.BaseDn)) errors.Add("PasswordSetup:BaseDn é obrigatório");
            if (string.IsNullOrWhiteSpace(ps.UserName)) errors.Add("PasswordSetup:UserName é obrigatório");
            else if (ps.UserName is "admin" or "authelia" || ps.UserName.Contains("admin", StringComparison.OrdinalIgnoreCase)) errors.Add("PasswordSetup:UserName deve ser a conta técnica restrita (não administrativa nem authelia)");
            if (string.IsNullOrWhiteSpace(ps.PasswordFile) || !File.Exists(ps.PasswordFile)) errors.Add("PasswordSetup:PasswordFile ausente ou inexistente");
            if (!ps.UseTls && !ps.AllowInsecureTransport) errors.Add("PasswordSetup:UseTls=false exige AllowInsecureTransport=true (apenas laboratório)");
            if (ps.TimeoutSeconds is < 1 or > 60) errors.Add("PasswordSetup:TimeoutSeconds fora de 1–60");
        }

        var rl = o.RateLimiting;
        if (rl.ReadPermitLimit is < 1 or > 100_000) errors.Add("RateLimiting:ReadPermitLimit fora de 1–100000");
        if (rl.WritePermitLimit is < 1 or > 100_000) errors.Add("RateLimiting:WritePermitLimit fora de 1–100000");
        if (rl.WindowSeconds is < 1 or > 3600) errors.Add("RateLimiting:WindowSeconds fora de 1–3600");
        if (rl.MaxPartitions is < 10 or > 100_000) errors.Add("RateLimiting:MaxPartitions fora de 10–100000");
        if (rl.AcceptPermitLimit is < 1 or > 100_000) errors.Add("RateLimiting:AcceptPermitLimit fora de 1–100000");
        if (rl.AcceptGlobalPermitLimit is < 1 or > 100_000) errors.Add("RateLimiting:AcceptGlobalPermitLimit fora de 1–100000");

        var c = o.Cpf; // chaves de CPF: SOMENTE para o caminho de escrita
        if (string.IsNullOrWhiteSpace(c.EncryptionKeysDirectory) || !Directory.Exists(c.EncryptionKeysDirectory)) errors.Add("Cpf:EncryptionKeysDirectory ausente ou inexistente");
        if (!AccessGateway.Identity.Protection.CpfKeyring.IsValidKeyId(c.ActiveKeyId)) errors.Add("Cpf:ActiveKeyId inválido");
        if (string.IsNullOrWhiteSpace(c.HmacKeyFile) || !File.Exists(c.HmacKeyFile)) errors.Add("Cpf:HmacKeyFile ausente ou inexistente");

        return errors.Count == 0 ? ValidateOptionsResult.Success : ValidateOptionsResult.Fail(errors);

        void Db(string section, AdminApiOptions.DatabaseOptions d, string role)
        {
            if (string.IsNullOrWhiteSpace(d.Host)) errors.Add($"{section}:Host é obrigatório");
            if (d.Port is < 1 or > 65535) errors.Add($"{section}:Port inválido");
            if (string.IsNullOrWhiteSpace(d.Name)) errors.Add($"{section}:Name é obrigatório");
            if (d.Username != role) errors.Add($"{section}:Username deve ser {role}");
            if (string.IsNullOrWhiteSpace(d.PasswordFile)) errors.Add($"{section}:PasswordFile é obrigatório");
            else if (!File.Exists(d.PasswordFile)) errors.Add($"{section}:PasswordFile não existe");
            else if (new FileInfo(d.PasswordFile).Length == 0) errors.Add($"{section}:PasswordFile está vazio");
            if (!Enum.TryParse<Npgsql.SslMode>(d.SslMode, true, out _)) errors.Add($"{section}:SslMode inválido");
        }
    }
}
