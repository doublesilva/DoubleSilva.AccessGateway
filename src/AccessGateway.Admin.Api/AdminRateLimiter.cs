using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using System.Text;

namespace AccessGateway.Admin.Api;

/// <summary>Política de limite: consultas ou comandos (cotas independentes).</summary>
public enum AdminRatePolicy
{
    AdminRead,
    AdminWrite,

    /// <summary>Aceitação pública de convites: por origem (IP).</summary>
    PublicAccept,

    /// <summary>Aceitação pública de convites: total de todas as origens.</summary>
    PublicAcceptGlobal,
}

/// <summary>Marca um endpoint como administrativo e limitado; a política (leitura/escrita) é derivada do método HTTP.</summary>
public sealed class AdminRateLimitedMarker;

/// <summary>Marca o endpoint PÚBLICO (anônimo) de aceitação: limitado por origem e no total, nunca pelo token nem por dados do cadastro.</summary>
public sealed class PublicRateLimitedMarker;

/// <summary>Resultado de uma tentativa de admissão.</summary>
public readonly record struct RateDecision(bool Allowed, int RetryAfterSeconds, bool CapacityExceeded, string PartitionTag);

/// <summary>
/// Limitador de janela fixa EM MEMÓRIA, sem fila: a requisição é admitida imediatamente ou recusada. Partição = (política, hash SHA-256 de <c>iss</c> + <c>sub</c>):
/// cada administrador (por emissor) tem cota própria, e leitura e escrita nunca compartilham cota. O número de partições é limitado (<c>MaxPartitions</c>) e
/// janelas vencidas são descartadas (retenção = janela), então a memória não cresce sem limite. Com a tabela cheia de janelas VIGENTES, novas partições são
/// recusadas (falha fechada). Não é compartilhado entre instâncias do processo.
/// </summary>
public sealed class AdminRateLimiter
{
    public static readonly Meter Meter = new("AccessGateway.Admin.Api");

    private static readonly Counter<long> Blocked = Meter.CreateCounter<long>("agw.admin.ratelimit.blocked", description: "Requisições administrativas recusadas por limite de frequência.");

    private sealed class Window
    {
        public DateTimeOffset Start;

        public int Count;
    }

    private readonly TimeProvider _clock;
    private readonly int _readLimit;
    private readonly int _writeLimit;
    private readonly int _acceptLimit;
    private readonly int _acceptGlobalLimit;
    private readonly TimeSpan _window;
    private readonly int _maxPartitions;
    private readonly Dictionary<string, Window> _windows = [];
    private readonly object _gate = new();
    private DateTimeOffset _lastPurge;

    public AdminRateLimiter(TimeProvider clock, int readLimit, int writeLimit, TimeSpan window, int maxPartitions, int acceptLimit = 10, int acceptGlobalLimit = 60)
    {
        _clock = clock;
        _readLimit = readLimit;
        _writeLimit = writeLimit;
        _acceptLimit = acceptLimit;
        _acceptGlobalLimit = acceptGlobalLimit;
        _window = window;
        _maxPartitions = maxPartitions;
        _lastPurge = clock.GetUtcNow();
    }

    /// <summary>Partições mantidas agora (para testes e diagnóstico).</summary>
    public int PartitionCount
    {
        get
        {
            lock (_gate) return _windows.Count;
        }
    }

    /// <summary>Hash estável da identidade autenticada. Só <c>iss</c> e <c>sub</c> do token validado entram; nada vindo direto do cliente.</summary>
    public static string PartitionKey(string issuer, string subject)
        => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(issuer + "\n" + subject)));

    public RateDecision TryAcquire(AdminRatePolicy policy, string issuer, string subject)
    {
        var key = PartitionKey(issuer, subject);
        var tag = key[..8]; // prefixo curto só para correlacionar logs; nunca a chave completa
        var limit = policy switch { AdminRatePolicy.AdminRead => _readLimit, AdminRatePolicy.AdminWrite => _writeLimit, AdminRatePolicy.PublicAccept => _acceptLimit, _ => _acceptGlobalLimit };
        var composite = policy switch { AdminRatePolicy.AdminRead => "R:", AdminRatePolicy.AdminWrite => "W:", AdminRatePolicy.PublicAccept => "A:", _ => "G:" } + key;
        lock (_gate)
        {
            var now = _clock.GetUtcNow();
            if (now - _lastPurge >= _window) PurgeExpired(now);
            if (_windows.TryGetValue(composite, out var w))
            {
                if (now - w.Start >= _window)
                {
                    w.Start = now;
                    w.Count = 0;
                }
            }
            else
            {
                if (_windows.Count >= _maxPartitions) PurgeExpired(now);
                if (_windows.Count >= _maxPartitions) return Deny(policy, tag, (int)Math.Ceiling(_window.TotalSeconds), capacity: true); // todas vigentes: falha fechada
                w = new Window { Start = now, Count = 0 };
                _windows[composite] = w;
            }

            if (w.Count >= limit) return Deny(policy, tag, Math.Max(1, (int)Math.Ceiling((w.Start + _window - now).TotalSeconds)), capacity: false);
            w.Count++;
            return new RateDecision(true, 0, false, tag);
        }
    }

    private void PurgeExpired(DateTimeOffset now)
    {
        foreach (var k in _windows.Where(p => now - p.Value.Start >= _window).Select(p => p.Key).ToList()) _windows.Remove(k);
        _lastPurge = now;
    }

    private static RateDecision Deny(AdminRatePolicy policy, string tag, int retryAfter, bool capacity)
    {
        Blocked.Add(1, new KeyValuePair<string, object?>("policy", policy.ToString()), new KeyValuePair<string, object?>("reason", capacity ? "capacity" : "limit"));
        return new RateDecision(false, retryAfter, capacity, tag);
    }
}
