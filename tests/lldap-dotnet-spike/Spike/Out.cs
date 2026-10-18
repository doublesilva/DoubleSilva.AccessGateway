using System.Security.Cryptography;
using System.Text;

namespace LldapDotnetSpike;

/// <summary>
/// Toda saída passa por aqui. Os segredos conhecidos são mascarados na tela, mas o texto BRUTO é guardado só para a verificação final:
/// se algum segredo (ou um JWT / cabeçalho Authorization) aparecer no que o próprio protótipo formatou, o teste de vazamento falha.
/// </summary>
internal static class Out
{
    private static readonly List<string> Secrets = [];
    private static readonly StringBuilder Raw = new();
    private static readonly object Gate = new();
    public static int Passed;
    public static int Failed;

    public static string NewPassword(string label = "")
    {
        var pw = $"Lab!{Convert.ToHexString(RandomNumberGenerator.GetBytes(10)).ToLowerInvariant()}{label}Zz9";
        Register(pw);
        return pw;
    }

    public static void Register(string secret)
    {
        lock (Gate) Secrets.Add(secret);
    }

    public static IReadOnlyList<string> RegisteredSecrets
    {
        get
        {
            lock (Gate) return Secrets.ToList();
        }
    }

    public static void Line(string text = "")
    {
        lock (Gate)
        {
            Raw.AppendLine(text);
            var shown = text;
            foreach (var s in Secrets) shown = shown.Replace(s, "***", StringComparison.Ordinal);
            Console.WriteLine(shown);
        }
    }

    public static void Check(string name, bool ok, string detail = "")
    {
        if (ok) Interlocked.Increment(ref Passed); else Interlocked.Increment(ref Failed);
        Line($"[{(ok ? "PASS" : "FAIL")}] {name}{(detail.Length > 0 ? $" — {detail}" : "")}");
    }

    public static void Info(string text) => Line($"       {text}");

    /// <summary>Procura segredos, JWTs e cabeçalhos de autenticação em tudo que foi formatado.</summary>
    public static (bool Clean, string Detail) LeakScan()
    {
        lock (Gate)
        {
            var raw = Raw.ToString();
            foreach (var s in Secrets)
            {
                if (raw.Contains(s, StringComparison.Ordinal)) return (false, "um segredo registrado apareceu na saída");
            }

            if (raw.Contains("eyJ", StringComparison.Ordinal)) return (false, "padrão de JWT na saída");
            if (raw.Contains("Bearer ", StringComparison.Ordinal)) return (false, "cabeçalho Authorization na saída");
            return (true, $"{Secrets.Count} segredos registrados, nenhum na saída");
        }
    }
}
