using System.Security.Cryptography;
using System.Text;
using AccessGateway.Identity;
using AccessGateway.Identity.Persistence;

namespace AccessGateway.Admin.Api;

/// <summary>
/// Chave PRÓPRIA da idempotência (arquivo protegido, base64 de 32 bytes; independente das chaves de CPF). Todas as saídas são HMAC-SHA256 com separação de domínio
/// ("rótulo") e codificação com tamanho prefixado em cada campo, de modo que dados de baixa entropia (CPF, nome) não podem ser adivinhados a partir do banco e
/// campos diferentes nunca colidem por concatenação. O CPF participa da impressão, mas só o HMAC resultante é persistido.
/// </summary>
public sealed class IdempotencyKeyring : IDisposable
{
    public const string Endpoint = "POST /api/admin/users";

    private readonly byte[] _key;

    private IdempotencyKeyring(byte[] key) => _key = key;

    /// <summary>Carrega e valida a chave. Qualquer problema lança <see cref="InvalidOperationException"/> sem caminho nem conteúdo na mensagem.</summary>
    public static IdempotencyKeyring Load(string path, bool requireRestrictedFileModes, string? cpfHmacKeyPath)
    {
        if (!File.Exists(path)) throw new InvalidOperationException("Chave de idempotência ausente.");
        if (requireRestrictedFileModes && !OperatingSystem.IsWindows()
            && (File.GetUnixFileMode(path) & (UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute)) != 0)
            throw new InvalidOperationException("Permissões da chave de idempotência são amplas demais.");
        byte[] key;
        try
        {
            key = Convert.FromBase64String(File.ReadAllText(path).Trim());
        }
        catch (FormatException)
        {
            throw new InvalidOperationException("Chave de idempotência inválida.");
        }

        if (key.Length != 32 || key.Distinct().Count() < 4) throw new InvalidOperationException("Chave de idempotência inválida.");
        if (cpfHmacKeyPath is not null && File.Exists(cpfHmacKeyPath))
        {
            try
            {
                if (CryptographicOperations.FixedTimeEquals(key, Convert.FromBase64String(File.ReadAllText(cpfHmacKeyPath).Trim()))) throw new InvalidOperationException("A chave de idempotência não pode repetir a chave HMAC do CPF.");
            }
            catch (FormatException)
            {
                // a chave do CPF é validada por quem a carrega
            }
        }

        return new IdempotencyKeyring(key);
    }

    /// <summary>
    /// Impressões da requisição, ou <c>null</c> se algum campo não passar na validação do DOMÍNIO (as mesmas regras e normalizações do cadastro; então a requisição
    /// segue o caminho normal e recebe o 400 de validação, sem idempotência).
    /// </summary>
    public AdminIdempotency? TryBuild(string issuer, string subject, Guid idempotencyKey, CreateUserRequest body)
    {
        var name = PersonName.Create(body.FullName);
        var user = Username.Create(body.Username);
        var mail = EmailAddress.Create(body.Email);
        var cpf = Cpf.Create(body.Cpf);
        var hasPhone = !string.IsNullOrWhiteSpace(body.Phone);
        var phone = hasPhone ? PhoneNumber.Create(body.Phone) : null;
        if (!name.IsSuccess || !user.IsSuccess || !mail.IsSuccess || !cpf.IsSuccess || (phone is not null && !phone.IsSuccess)) return null;
        var keyId = Mac("agw/idem/key/v1", "POST", Endpoint, issuer, subject, idempotencyKey.ToString("D"));
        var actor = Mac("agw/idem/actor/v1", issuer, subject);
        var fingerprint = Mac("agw/idem/request/v1", "POST", Endpoint, issuer, subject, name.Value.Value, user.Value.Value, mail.Value.Value, cpf.Value.Digits, phone is null ? "" : phone.Value.E164);
        return new AdminIdempotency(keyId, fingerprint, actor);
    }

    private byte[] Mac(string label, params string[] parts)
    {
        using var ms = new MemoryStream();
        foreach (var part in new[] { label }.Concat(parts))
        {
            var bytes = Encoding.UTF8.GetBytes(part);
            ms.Write(BitConverter.GetBytes(bytes.Length));
            ms.Write(bytes);
        }

        return HMACSHA256.HashData(_key, ms.ToArray());
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(_key);
}
