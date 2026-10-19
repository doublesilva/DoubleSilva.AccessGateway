namespace AccessGateway.Identity;

/// <summary>
/// Telefone de pessoa, normalizado em <b>E.164</b> (ex.: <c>+5551999990001</c>; vai para o atributo <c>phone</c> → claim <c>phone_number</c>).
/// <para>Entrada: dígitos com espaços, hífens, pontos e parênteses opcionais.</para>
/// <list type="bullet">
/// <item>Com <c>+</c>: número internacional; até 15 dígitos, código de país sem zero inicial. <c>+55</c> segue as regras brasileiras abaixo.</item>
/// <item>Sem <c>+</c>: número <b>brasileiro</b> nacional com DDD (10 ou 11 dígitos); recebe <c>+55</c>. Prefixos de operadora/longa distância
/// (<c>0xx</c>) e o <c>00</c> internacional são recusados (formato ambíguo).</item>
/// <item>Brasil: DDD da lista da Anatel; fixo com 8 dígitos começando por 2–5; celular com 9 dígitos começando por 9.</item>
/// </list>
/// Outros países: só a estrutura E.164 (8 a 15 dígitos no total) — não há plano de numeração por país.
/// </summary>
public sealed class PhoneNumber : IEquatable<PhoneNumber>
{
    private static readonly HashSet<int> BrazilAreaCodes =
    [
        11, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 24, 27, 28, 31, 32, 33, 34, 35, 37, 38, 41, 42, 43, 44, 45, 46, 47, 48, 49,
        51, 53, 54, 55, 61, 62, 63, 64, 65, 66, 67, 68, 69, 71, 73, 74, 75, 77, 79, 81, 82, 83, 84, 85, 86, 87, 88, 89,
        91, 92, 93, 94, 95, 96, 97, 98, 99,
    ];

    private PhoneNumber(string e164) => E164 = e164;

    /// <summary>Forma canônica E.164, com <c>+</c>.</summary>
    public string E164 { get; }

    public static Result<PhoneNumber> Create(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return Result<PhoneNumber>.Fail(IdentityField.Phone, IdentityErrorCode.Required);
        var text = input.Trim();
        var international = text.StartsWith('+');
        if (international) text = text[1..];
        var digits = new System.Text.StringBuilder(16);
        foreach (var c in text)
        {
            if (c is >= '0' and <= '9') digits.Append(c);
            else if (c is not (' ' or '-' or '.' or '(' or ')')) return Fail(IdentityErrorCode.InvalidCharacters);
        }

        var d = digits.ToString();
        if (d.Length == 0) return Fail(IdentityErrorCode.Required);
        if (!international)
        {
            if (d[0] == '0') return Fail(IdentityErrorCode.InvalidFormat); // 0xx (operadora) ou 00 (internacional): ambíguo
            if (d.Length is not (10 or 11)) return Fail(d.Length < 10 ? IdentityErrorCode.TooShort : IdentityErrorCode.TooLong);
            d = "55" + d;
        }

        if (d.Length > 15) return Fail(IdentityErrorCode.TooLong);
        if (d.Length < 8) return Fail(IdentityErrorCode.TooShort);
        if (d[0] == '0') return Fail(IdentityErrorCode.InvalidArea);
        if (d.StartsWith("55", StringComparison.Ordinal))
        {
            var national = d[2..];
            if (national.Length is not (10 or 11)) return Fail(national.Length < 10 ? IdentityErrorCode.TooShort : IdentityErrorCode.TooLong);
            if (!BrazilAreaCodes.Contains(int.Parse(national[..2], System.Globalization.CultureInfo.InvariantCulture))) return Fail(IdentityErrorCode.InvalidArea);
            var subscriber = national[2..];
            var valid = subscriber.Length == 9 ? subscriber[0] == '9' : subscriber[0] is >= '2' and <= '5';
            if (!valid) return Fail(IdentityErrorCode.InvalidFormat);
        }

        return Result<PhoneNumber>.Ok(new PhoneNumber("+" + d));
    }

    private static Result<PhoneNumber> Fail(IdentityErrorCode code) => Result<PhoneNumber>.Fail(IdentityField.Phone, code);

    public bool Equals(PhoneNumber? other) => other is not null && string.Equals(E164, other.E164, StringComparison.Ordinal);

    public override bool Equals(object? obj) => Equals(obj as PhoneNumber);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(E164);

    /// <summary>Mascarado: código do país e os 4 últimos dígitos, ex.: <c>+55*******0001</c>.</summary>
    public override string ToString() => E164[..3] + new string('*', E164.Length - 7) + E164[^4..];
}
