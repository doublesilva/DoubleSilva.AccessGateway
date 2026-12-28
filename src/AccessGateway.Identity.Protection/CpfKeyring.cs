using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace AccessGateway.Identity.Protection;

/// <summary>
/// Onde as chaves estão. Layout (modelo para a implantação futura, tudo em arquivos de secrets, fora do banco e do repositório):
/// <code>
/// ${GATEWAY_ROOT}/secrets/identity/cpf-encryption/&lt;keyId&gt;.key   uma por versão (ex.: k2026a.key, k2027a.key); base64 de 32 bytes
/// ${GATEWAY_ROOT}/secrets/identity/cpf-hmac.key                  UMA chave de unicidade, base64 de 32 bytes, independente das de cifra
/// </code>
/// A chave ATIVA (<see cref="ActiveKeyId"/>) vem da configuração (o compositor lê de onde preferir).
/// </summary>
public sealed record CpfKeyFiles(string EncryptionKeysDirectory, string ActiveKeyId, string HmacKeyFile)
{
    /// <summary>Em Unix, recusa arquivo com permissão para grupo/outros. Só desligue quando o orquestrador montar secrets 0444 por contêiner isolado.</summary>
    public bool RequireRestrictedFileModes { get; init; } = true;
}

/// <summary>
/// Chaveiro imutável: N chaves de cifra identificadas (uma ativa) e UMA chave HMAC independente. Todas com 32 bytes.
/// Recusa material repetido entre quaisquer duas chaves (inclusive cifra × HMAC), material trivial (todos os bytes iguais) e chave ativa ausente.
/// O material é zerado em <see cref="Dispose"/>.
/// </summary>
public sealed partial class CpfKeyring : IDisposable
{
    public const int KeyLength = 32;

    private readonly Dictionary<string, byte[]> _encryptionKeys;
    private readonly byte[] _hmacKey;

    private CpfKeyring(Dictionary<string, byte[]> encryptionKeys, string activeKeyId, byte[] hmacKey)
    {
        _encryptionKeys = encryptionKeys;
        ActiveKeyId = activeKeyId;
        _hmacKey = hmacKey;
    }

    public string ActiveKeyId { get; }

    /// <summary>Identificadores das chaves de cifra conhecidas (para diagnóstico; nunca o material).</summary>
    public IReadOnlyCollection<string> KeyIds => _encryptionKeys.Keys;

    public static bool IsValidKeyId(string? keyId) => keyId is not null && KeyIdPattern().IsMatch(keyId);

    /// <summary>Cria o chaveiro a partir de bytes (os arrays são COPIADOS; o chamador pode zerar os seus).</summary>
    public static CpfKeyring Create(IReadOnlyDictionary<string, byte[]> encryptionKeys, string activeKeyId, byte[] hmacKey)
    {
        ArgumentNullException.ThrowIfNull(encryptionKeys);
        ArgumentNullException.ThrowIfNull(hmacKey);
        if (!IsValidKeyId(activeKeyId)) throw new CpfProtectionException(CpfProtectionErrorCode.InvalidInput);
        if (encryptionKeys.Count == 0) throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
        if (!encryptionKeys.ContainsKey(activeKeyId)) throw new CpfProtectionException(CpfProtectionErrorCode.KeysNotIndependent);

        var copy = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        var hmac = (byte[])hmacKey.Clone();
        try
        {
            foreach (var (id, key) in encryptionKeys)
            {
                if (!IsValidKeyId(id)) throw new CpfProtectionException(CpfProtectionErrorCode.InvalidInput);
                if (key is null || key.Length != KeyLength || IsTrivial(key)) throw new CpfProtectionException(CpfProtectionErrorCode.KeyInvalid);
                copy[id] = (byte[])key.Clone();
            }

            if (hmac.Length != KeyLength || IsTrivial(hmac)) throw new CpfProtectionException(CpfProtectionErrorCode.KeyInvalid);

            // Independência: nenhuma chave de cifra pode repetir outra, nem a HMAC (comparação em tempo constante).
            var all = copy.Values.Append(hmac).ToList();
            for (var i = 0; i < all.Count; i++)
            {
                for (var j = i + 1; j < all.Count; j++)
                {
                    if (CryptographicOperations.FixedTimeEquals(all[i], all[j])) throw new CpfProtectionException(CpfProtectionErrorCode.KeysNotIndependent);
                }
            }

            return new CpfKeyring(copy, activeKeyId, hmac);
        }
        catch
        {
            foreach (var k in copy.Values) CryptographicOperations.ZeroMemory(k);
            CryptographicOperations.ZeroMemory(hmac);
            throw;
        }
    }

    /// <summary>Lê as chaves dos arquivos. Qualquer problema vira <see cref="CpfProtectionException"/> sem caminho nem conteúdo na mensagem.</summary>
    public static CpfKeyring LoadFromFiles(CpfKeyFiles files)
    {
        ArgumentNullException.ThrowIfNull(files);
        if (!Directory.Exists(files.EncryptionKeysDirectory)) throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        byte[]? hmac = null;
        try
        {
            foreach (var path in Directory.EnumerateFiles(files.EncryptionKeysDirectory, "*.key").Order(StringComparer.Ordinal))
            {
                var id = Path.GetFileNameWithoutExtension(path);
                if (!IsValidKeyId(id)) throw new CpfProtectionException(CpfProtectionErrorCode.InvalidInput);
                keys[id] = ReadKeyFile(path, files.RequireRestrictedFileModes);
            }

            hmac = ReadKeyFile(files.HmacKeyFile, files.RequireRestrictedFileModes);
            return Create(keys, files.ActiveKeyId, hmac);
        }
        finally
        {
            foreach (var k in keys.Values) CryptographicOperations.ZeroMemory(k); // Create() copiou; zera os temporários
            if (hmac is not null) CryptographicOperations.ZeroMemory(hmac);
        }
    }

    /// <summary>Chave de cifra do identificador (a ativa ou uma antiga, só para decifrar).</summary>
    internal bool TryGetEncryptionKey(string keyId, out byte[] key)
    {
        if (_encryptionKeys.TryGetValue(keyId, out var k))
        {
            key = k;
            return true;
        }

        key = [];
        return false;
    }

    internal byte[] ActiveKey => _encryptionKeys[ActiveKeyId];

    internal byte[] HmacKey => _hmacKey;

    public void Dispose()
    {
        foreach (var k in _encryptionKeys.Values) CryptographicOperations.ZeroMemory(k);
        CryptographicOperations.ZeroMemory(_hmacKey);
    }

    /// <summary>Sem material nem identificadores sensíveis.</summary>
    public override string ToString() => $"CpfKeyring({_encryptionKeys.Count} chaves de cifra, ativa={ActiveKeyId})";

    private static byte[] ReadKeyFile(string path, bool requireRestricted)
    {
        string text;
        try
        {
            if (!File.Exists(path)) throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
            if (requireRestricted && !OperatingSystem.IsWindows())
            {
                var mode = File.GetUnixFileMode(path);
                const UnixFileMode open = UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute
                                          | UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;
                if ((mode & open) != 0) throw new CpfProtectionException(CpfProtectionErrorCode.KeyFilePermissions);
            }

            text = File.ReadAllText(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
        }

        var trimmed = string.Concat(text.Where(c => !char.IsWhiteSpace(c)));
        if (trimmed.Length == 0) throw new CpfProtectionException(CpfProtectionErrorCode.KeyMissing);
        var bytes = new byte[KeyLength + 3];
        if (!Convert.TryFromBase64String(trimmed, bytes, out var written) || written != KeyLength)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new CpfProtectionException(CpfProtectionErrorCode.KeyInvalid);
        }

        var key = bytes[..KeyLength];
        CryptographicOperations.ZeroMemory(bytes);
        return key;
    }

    private static bool IsTrivial(byte[] key) => key.All(b => b == key[0]);

    [GeneratedRegex("^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}\\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();
}
