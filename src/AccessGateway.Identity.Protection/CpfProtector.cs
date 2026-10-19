using System.Security.Cryptography;
using System.Text;

namespace AccessGateway.Identity.Protection;

/// <summary>
/// Proteção do CPF.
/// <list type="bullet">
/// <item><b>Confidencialidade</b>: AES-256-GCM, nonce ALEATÓRIO de 96 bits novo a cada cifragem (nunca reutilizado), tag de 128 bits.
/// Dado autenticado (AAD) = <c>versão ‖ PersonId(16, big-endian RFC 4122) ‖ keyId(UTF-8)</c>: o registro só decifra para a mesma pessoa e a mesma chave.</item>
/// <item><b>Unicidade</b>: HMAC-SHA256 dos 11 dígitos ASCII, com chave PRÓPRIA (independente das de cifra) — determinístico só no identificador,
/// nunca no dado cifrado.</item>
/// </list>
/// Formato v1 (40 bytes): <c>0x01 ‖ nonce[12] ‖ texto cifrado[11] ‖ tag[16]</c>.
/// Não há caminho que devolva o CPF quando a cifra falha: qualquer problema é <see cref="CpfProtectionException"/>.
/// </summary>
public sealed class CpfProtector(CpfKeyring keyring) : ICpfProtector, ICpfRecoverer, ICpfKeyRotation
{
    public const byte FormatVersion = 1;
    public const int NonceLength = 12;
    public const int TagLength = 16;
    public const int CpfLength = 11;
    public const int Version1Length = 1 + NonceLength + CpfLength + TagLength;

    private readonly CpfKeyring _keyring = keyring ?? throw new ArgumentNullException(nameof(keyring));

    public string ActiveKeyId => _keyring.ActiveKeyId;

    public ProtectedCpfValue Protect(Cpf cpf, Guid personId)
    {
        ArgumentNullException.ThrowIfNull(cpf);
        return new ProtectedCpfValue(Encrypt(cpf, personId, _keyring.ActiveKeyId, _keyring.ActiveKey, null), _keyring.ActiveKeyId, ComputeUniquenessId(cpf));
    }

    public byte[] ComputeUniquenessId(Cpf cpf)
    {
        ArgumentNullException.ThrowIfNull(cpf);
        Span<byte> digits = stackalloc byte[CpfLength];
        try
        {
            Encoding.ASCII.GetBytes(cpf.Digits, digits);
            return HMACSHA256.HashData(_keyring.HmacKey, digits);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(digits);
        }
    }

    public Cpf Recover(ReadOnlyMemory<byte> ciphertext, string keyId, Guid personId)
    {
        var plaintext = Decrypt(ciphertext.Span, keyId, personId);
        try
        {
            var text = Encoding.ASCII.GetString(plaintext);
            var cpf = Cpf.Create(text);
            return cpf.IsSuccess ? cpf.Value : throw new CpfProtectionException(CpfProtectionErrorCode.MalformedData);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    public bool NeedsReencryption(string keyId) => !string.Equals(keyId, _keyring.ActiveKeyId, StringComparison.Ordinal);

    public ProtectedCpfValue Reencrypt(ReadOnlyMemory<byte> ciphertext, string keyId, Guid personId)
    {
        var cpf = Recover(ciphertext, keyId, personId);
        return Protect(cpf, personId);
    }

    /// <summary>Cifra com nonce dado (somente testes de vetor conhecido); em produção o nonce é sempre aleatório.</summary>
    internal byte[] EncryptWithNonceForTests(Cpf cpf, Guid personId, ReadOnlySpan<byte> nonce)
        => Encrypt(cpf, personId, _keyring.ActiveKeyId, _keyring.ActiveKey, nonce.ToArray());

    internal static byte[] AssociatedData(Guid personId, string keyId)
    {
        var id = personId.ToByteArray(bigEndian: true);
        var key = Encoding.UTF8.GetBytes(keyId);
        var aad = new byte[1 + id.Length + key.Length];
        aad[0] = FormatVersion;
        id.CopyTo(aad, 1);
        key.CopyTo(aad, 1 + id.Length);
        return aad;
    }

    private static byte[] Encrypt(Cpf cpf, Guid personId, string keyId, byte[] key, byte[]? fixedNonce)
    {
        if (personId == Guid.Empty) throw new CpfProtectionException(CpfProtectionErrorCode.InvalidInput);
        var output = new byte[Version1Length];
        output[0] = FormatVersion;
        var nonce = output.AsSpan(1, NonceLength);
        if (fixedNonce is null) RandomNumberGenerator.Fill(nonce); else fixedNonce.CopyTo(nonce);
        Span<byte> plaintext = stackalloc byte[CpfLength];
        try
        {
            Encoding.ASCII.GetBytes(cpf.Digits, plaintext);
            using var aes = new AesGcm(key, TagLength);
            aes.Encrypt(nonce, plaintext, output.AsSpan(1 + NonceLength, CpfLength), output.AsSpan(1 + NonceLength + CpfLength, TagLength), AssociatedData(personId, keyId));
            return output;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    private byte[] Decrypt(ReadOnlySpan<byte> data, string keyId, Guid personId)
    {
        if (personId == Guid.Empty || !CpfKeyring.IsValidKeyId(keyId)) throw new CpfProtectionException(CpfProtectionErrorCode.InvalidInput);
        if (data.IsEmpty) throw new CpfProtectionException(CpfProtectionErrorCode.MalformedData);
        if (data[0] != FormatVersion) throw new CpfProtectionException(data.Length < 1 + NonceLength + TagLength ? CpfProtectionErrorCode.MalformedData : CpfProtectionErrorCode.UnsupportedVersion);
        if (data.Length != Version1Length) throw new CpfProtectionException(CpfProtectionErrorCode.MalformedData);
        if (!_keyring.TryGetEncryptionKey(keyId, out var key)) throw new CpfProtectionException(CpfProtectionErrorCode.UnknownKeyId);

        var plaintext = new byte[CpfLength];
        try
        {
            using var aes = new AesGcm(key, TagLength);
            aes.Decrypt(data.Slice(1, NonceLength), data.Slice(1 + NonceLength, CpfLength), data.Slice(1 + NonceLength + CpfLength, TagLength), plaintext, AssociatedData(personId, keyId));
            return plaintext;
        }
        catch (CryptographicException)
        {
            CryptographicOperations.ZeroMemory(plaintext);
            throw new CpfProtectionException(CpfProtectionErrorCode.AuthenticationFailed);
        }
    }
}
