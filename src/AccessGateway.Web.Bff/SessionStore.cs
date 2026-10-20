using System.Collections.Concurrent;
using System.Security.Cryptography;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;

namespace AccessGateway.Web.Bff;

/// <summary>
/// Sessões no SERVIDOR (memória): o cookie só carrega uma chave opaca de 256 bits; tokens OIDC (id/access) ficam no ticket guardado aqui e nunca chegam ao navegador.
/// Expirada ou removida, a sessão deixa de existir. Reiniciar o BFF encerra as sessões (todos precisam entrar de novo) — sem refresh token a perda é aceitável.
/// </summary>
public sealed class MemorySessionStore(TimeProvider clock) : ITicketStore
{
    private readonly ConcurrentDictionary<string, AuthenticationTicket> _tickets = new(StringComparer.Ordinal);

    public int Count => _tickets.Count;

    public Task<string> StoreAsync(AuthenticationTicket ticket)
    {
        Prune();
        var key = Convert.ToHexString(RandomNumberGenerator.GetBytes(32));
        _tickets[key] = ticket;
        return Task.FromResult(key);
    }

    public Task RenewAsync(string key, AuthenticationTicket ticket)
    {
        _tickets[key] = ticket;
        return Task.CompletedTask;
    }

    public Task<AuthenticationTicket?> RetrieveAsync(string key)
    {
        if (!_tickets.TryGetValue(key, out var ticket)) return Task.FromResult<AuthenticationTicket?>(null);
        if (ticket.Properties.ExpiresUtc is { } exp && exp <= clock.GetUtcNow())
        {
            _tickets.TryRemove(key, out _);
            return Task.FromResult<AuthenticationTicket?>(null);
        }

        return Task.FromResult<AuthenticationTicket?>(ticket);
    }

    public Task RemoveAsync(string key)
    {
        _tickets.TryRemove(key, out _);
        return Task.CompletedTask;
    }

    private void Prune()
    {
        var now = clock.GetUtcNow();
        foreach (var (key, ticket) in _tickets)
            if (ticket.Properties.ExpiresUtc is { } exp && exp <= now) _tickets.TryRemove(key, out _);
    }
}
