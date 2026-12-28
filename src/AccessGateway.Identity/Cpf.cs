namespace AccessGateway.Identity;

/// <summary>
/// CPF de pessoa. Normalização: aceita só dígitos, pontos, hífens e espaços na entrada (ex.: <c>529.982.247-25</c>) e guarda os
/// <b>11 dígitos</b>. Validação pelos dois dígitos verificadores (módulo 11) e recusa de sequências repetidas (<c>000…</c> a <c>999…</c>).
/// <para>
/// Dado sensível: <see cref="ToString"/> é mascarado e nenhum erro carrega o valor. O mecanismo de armazenamento (ex.: HMAC para o
/// índice único no PostgreSQL) NÃO é decidido aqui; <see cref="Digits"/> é o único acesso ao valor e deve ficar restrito à camada que o
/// protegerá.
/// </para>
/// </summary>
public sealed class Cpf : IEquatable<Cpf>
{
    private Cpf(string digits) => Digits = digits;

    /// <summary>Os 11 dígitos normalizados. Não registrar, não exibir, não persistir em texto claro.</summary>
    public string Digits { get; }

    public static Result<Cpf> Create(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return Result<Cpf>.Fail(IdentityField.Cpf, IdentityErrorCode.Required);
        Span<char> digits = stackalloc char[11];
        var n = 0;
        foreach (var c in input)
        {
            if (c is >= '0' and <= '9')
            {
                if (n == 11) return Result<Cpf>.Fail(IdentityField.Cpf, IdentityErrorCode.TooLong);
                digits[n++] = c;
            }
            else if (c is not ('.' or '-' or ' '))
            {
                return Result<Cpf>.Fail(IdentityField.Cpf, IdentityErrorCode.InvalidCharacters);
            }
        }

        if (n < 11) return Result<Cpf>.Fail(IdentityField.Cpf, IdentityErrorCode.TooShort);
        var allSame = true;
        for (var i = 1; i < 11; i++) allSame &= digits[i] == digits[0];
        if (allSame) return Result<Cpf>.Fail(IdentityField.Cpf, IdentityErrorCode.RepeatedDigits);
        if (CheckDigit(digits[..9]) != digits[9] - '0' || CheckDigit(digits[..10]) != digits[10] - '0')
            return Result<Cpf>.Fail(IdentityField.Cpf, IdentityErrorCode.InvalidCheckDigits);
        return Result<Cpf>.Ok(new Cpf(new string(digits)));
    }

    /// <summary>Dígito verificador (módulo 11) sobre os 9 ou 10 primeiros dígitos.</summary>
    internal static int CheckDigit(ReadOnlySpan<char> prefix)
    {
        var sum = 0;
        for (var i = 0; i < prefix.Length; i++) sum += (prefix[i] - '0') * (prefix.Length + 1 - i);
        var rest = sum % 11;
        return rest < 2 ? 0 : 11 - rest;
    }

    public bool Equals(Cpf? other) => other is not null && string.Equals(Digits, other.Digits, StringComparison.Ordinal);

    public override bool Equals(object? obj) => Equals(obj as Cpf);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Digits);

    /// <summary>Mascarado: só os dois dígitos verificadores, ex.: <c>***.***.***-25</c>.</summary>
    public override string ToString() => $"***.***.***-{Digits[9..]}";
}
