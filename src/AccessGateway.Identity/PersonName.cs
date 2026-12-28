using System.Globalization;
using System.Text;

namespace AccessGateway.Identity;

/// <summary>
/// Nome completo de uma pessoa (vai para <c>display_name</c> no LLDAP e para o claim <c>name</c>).
/// Normalização: Unicode NFC, espaços nas pontas removidos e sequências de espaço reduzidas a um. Permitidos: letras (qualquer alfabeto),
/// marcas combinantes, espaço, apóstrofo (' ou ’), hífen e ponto. Sem dígitos, controle ou formatação invisível. 1 a 100 caracteres,
/// com pelo menos uma letra. Caixa preservada (não se "corrige" nome de pessoa).
/// </summary>
public sealed class PersonName : IEquatable<PersonName>
{
    public const int MaxLength = 100;

    private const char LineSeparator = (char)0x2028;
    private const char ParagraphSeparator = (char)0x2029;

    /// <summary>
    /// Em modo InvariantGlobalization o .NET NÃO normaliza (devolve o texto como veio): "José" decomposto e composto virariam nomes
    /// diferentes. Detectado uma vez; sem normalização a validação falha fechada em vez de aceitar um valor não normalizado.
    /// </summary>
    private static readonly bool NormalizationAvailable = ("e" + (char)0x0301).Normalize(NormalizationForm.FormC) == ((char)0x00E9).ToString();

    private PersonName(string value) => Value = value;

    public string Value { get; }

    public static Result<PersonName> Create(string? input)
    {
        if (string.IsNullOrWhiteSpace(input)) return Result<PersonName>.Fail(IdentityField.FullName, IdentityErrorCode.Required);
        if (!NormalizationAvailable)
            throw new InvalidOperationException("Normalização Unicode indisponível neste processo (InvariantGlobalization ou ICU ausente): nome não pode ser validado.");
        string normalized;
        try
        {
            normalized = input.Normalize(NormalizationForm.FormC);
        }
        catch (ArgumentException)
        {
            return Result<PersonName>.Fail(IdentityField.FullName, IdentityErrorCode.InvalidCharacters); // UTF-16 malformado
        }

        var sb = new StringBuilder(normalized.Length);
        var pendingSpace = false;
        var letters = 0;
        foreach (var c in normalized)
        {
            if (char.IsWhiteSpace(c))
            {
                if (c is '\n' or '\r' or '\t' or '\v' or '\f' or '\u0085' or LineSeparator or ParagraphSeparator)
                    return Result<PersonName>.Fail(IdentityField.FullName, IdentityErrorCode.InvalidCharacters);
                pendingSpace = sb.Length > 0;
                continue;
            }

            var category = char.GetUnicodeCategory(c);
            var allowed = char.IsLetter(c)
                          || category is UnicodeCategory.NonSpacingMark or UnicodeCategory.SpacingCombiningMark or UnicodeCategory.EnclosingMark
                          || c is '\'' or '’' or '-' or '.';
            if (!allowed) return Result<PersonName>.Fail(IdentityField.FullName, IdentityErrorCode.InvalidCharacters);
            if (char.IsLetter(c)) letters++;
            if (pendingSpace) sb.Append(' ');
            pendingSpace = false;
            sb.Append(c);
        }

        if (letters == 0) return Result<PersonName>.Fail(IdentityField.FullName, IdentityErrorCode.InvalidFormat);
        if (sb.Length > MaxLength) return Result<PersonName>.Fail(IdentityField.FullName, IdentityErrorCode.TooLong);
        return Result<PersonName>.Ok(new PersonName(sb.ToString()));
    }

    public bool Equals(PersonName? other) => other is not null && string.Equals(Value, other.Value, StringComparison.Ordinal);

    public override bool Equals(object? obj) => Equals(obj as PersonName);

    public override int GetHashCode() => StringComparer.Ordinal.GetHashCode(Value);

    /// <summary>Não expõe o nome (dado pessoal) em logs por acidente.</summary>
    public override string ToString() => "PersonName(***)";
}
