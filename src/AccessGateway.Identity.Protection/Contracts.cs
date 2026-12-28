namespace AccessGateway.Identity.Protection;

/// <summary>Motivo estável de uma falha criptográfica. Nunca vem acompanhado de CPF, chave ou conteúdo cifrado.</summary>
public enum CpfProtectionErrorCode
{
    /// <summary>Argumento inválido (ex.: PersonId vazio, identificador de chave fora do padrão).</summary>
    InvalidInput,

    /// <summary>Arquivo/diretório de chave ausente, ilegível ou vazio.</summary>
    KeyMissing,

    /// <summary>Chave com conteúdo inválido (não é base64, não tem 32 bytes, material trivial).</summary>
    KeyInvalid,

    /// <summary>Chaves de cifra e HMAC não são independentes (material repetido) ou o conjunto é incompatível (chave ativa ausente).</summary>
    KeysNotIndependent,

    /// <summary>Permissões do arquivo de chave abertas demais (grupo/outros).</summary>
    KeyFilePermissions,

    /// <summary>Dado cifrado vazio, truncado, com tamanho diferente do formato ou com conteúdo recuperado inválido.</summary>
    MalformedData,

    /// <summary>Versão do formato desconhecida.</summary>
    UnsupportedVersion,

    /// <summary>O identificador de chave do registro não existe no chaveiro.</summary>
    UnknownKeyId,

    /// <summary>Autenticação falhou: dado adulterado (nonce, texto cifrado ou tag), chave errada ou registro de outra pessoa/chave.</summary>
    AuthenticationFailed,
}

/// <summary>Erro da camada criptográfica. A mensagem é FIXA por código: sem CPF, chave, caminho de arquivo ou bytes cifrados.</summary>
public sealed class CpfProtectionException(CpfProtectionErrorCode code)
    : Exception($"Proteção do CPF: {Describe(code)}")
{
    public CpfProtectionErrorCode Code { get; } = code;

    internal static string Describe(CpfProtectionErrorCode code) => code switch
    {
        CpfProtectionErrorCode.InvalidInput => "argumento inválido.",
        CpfProtectionErrorCode.KeyMissing => "chave ausente ou ilegível.",
        CpfProtectionErrorCode.KeyInvalid => "chave inválida.",
        CpfProtectionErrorCode.KeysNotIndependent => "chaves incompatíveis ou não independentes.",
        CpfProtectionErrorCode.KeyFilePermissions => "permissões do arquivo de chave abertas demais.",
        CpfProtectionErrorCode.MalformedData => "dado protegido malformado.",
        CpfProtectionErrorCode.UnsupportedVersion => "versão do formato desconhecida.",
        CpfProtectionErrorCode.UnknownKeyId => "identificador de chave desconhecido.",
        _ => "autenticação do dado protegido falhou.",
    };
}

/// <summary>
/// Resultado da proteção, pronto para as colunas existentes de <c>identity.identities</c> (T09.5.2):
/// <see cref="Ciphertext"/> → <c>cpf_ciphertext</c>, <see cref="KeyId"/> → <c>cpf_key_id</c>, <see cref="UniquenessHmac"/> → <c>cpf_hmac</c>.
/// </summary>
public sealed class ProtectedCpfValue
{
    public ProtectedCpfValue(ReadOnlyMemory<byte> ciphertext, string keyId, ReadOnlyMemory<byte> uniquenessHmac)
    {
        Ciphertext = ciphertext.ToArray();
        KeyId = keyId;
        UniquenessHmac = uniquenessHmac.ToArray();
    }

    /// <summary>Formato versionado: <c>versão(1) ‖ nonce(12) ‖ texto cifrado(11) ‖ tag(16)</c> = 40 bytes na versão 1.</summary>
    public ReadOnlyMemory<byte> Ciphertext { get; }

    /// <summary>Identificador da chave de cifra usada (não confundir com a chave HMAC).</summary>
    public string KeyId { get; }

    /// <summary>HMAC-SHA256 de 32 bytes sobre os 11 dígitos; chave de unicidade.</summary>
    public ReadOnlyMemory<byte> UniquenessHmac { get; }

    public override string ToString() => "ProtectedCpfValue(***)";
}

/// <summary>Proteger o CPF e gerar o identificador de unicidade. NÃO recupera o CPF.</summary>
public interface ICpfProtector
{
    /// <summary>Cifra com a chave ATIVA (AES-256-GCM, nonce novo) e calcula o HMAC. <paramref name="personId"/> entra como dado autenticado.</summary>
    ProtectedCpfValue Protect(Cpf cpf, Guid personId);

    /// <summary>HMAC-SHA256 de 32 bytes dos 11 dígitos, com a chave de unicidade (estável entre rotações da chave de cifra).</summary>
    byte[] ComputeUniquenessId(Cpf cpf);

    /// <summary>Identificador da chave de cifra usada em novas cifragens.</summary>
    string ActiveKeyId { get; }
}

/// <summary>
/// Recuperação do CPF em claro: capacidade SEPARADA e explícita (quem a recebe por injeção declara que precisa ler CPF). A autorização de
/// quem pode chamá-la é da camada de aplicação; esta camada só decifra.
/// </summary>
public interface ICpfRecoverer
{
    /// <summary>Decifra o registro. Falha (nunca devolve valor parcial ou o texto cifrado) se algo estiver adulterado, for de outra pessoa ou de outra chave.</summary>
    Cpf Recover(ReadOnlyMemory<byte> ciphertext, string keyId, Guid personId);
}

/// <summary>Rotação da chave de cifra: recifra um registro com a chave ativa, sem alterar o identificador de unicidade.</summary>
public interface ICpfKeyRotation
{
    /// <summary>O registro foi cifrado com uma chave que não é a ativa?</summary>
    bool NeedsReencryption(string keyId);

    /// <summary>Decifra com a chave do registro e cifra de novo com a ativa (nonce novo). O <see cref="ProtectedCpfValue.UniquenessHmac"/> volta idêntico.</summary>
    ProtectedCpfValue Reencrypt(ReadOnlyMemory<byte> ciphertext, string keyId, Guid personId);
}
