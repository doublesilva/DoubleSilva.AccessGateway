using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;

namespace LldapDotnetSpike.Client;

public sealed record LdapUserEntry(string Uid, string? EntryUuid, string? Mail, IReadOnlyList<string> MemberOf);

/// <summary>
/// LDAP (porta 3890): bind da conta de serviço, buscas e Password Modify (RFC 3062, OID 1.3.6.1.4.1.4203.1.11.1).
/// Uma conexão por operação (simples e sem estado compartilhado); a senha vem de um provedor e não é guardada.
/// ATENÇÃO: a porta 3890 é texto claro. Na produção o tráfego fica na rede interna do compose, como o do Authelia hoje.
/// </summary>
public sealed class LldapLdapClient(LldapOptions options, string uid, Func<string> passwordProvider)
{
    private const string PasswordModifyOid = "1.3.6.1.4.1.4203.1.11.1";

    public static string EscapeFilterValue(string value)
    {
        var sb = new StringBuilder();
        foreach (var b in Encoding.UTF8.GetBytes(value))
        {
            if (b is (byte)'*' or (byte)'(' or (byte)')' or (byte)'\\' or 0 || b >= 0x80) sb.Append('\\').Append(b.ToString("x2"));
            else sb.Append((char)b);
        }

        return sb.ToString();
    }

    private LdapConnection Connect()
    {
        var conn = new LdapConnection(new LdapDirectoryIdentifier(options.Host, options.LdapPort)) { AuthType = AuthType.Basic, Timeout = options.Timeout };
        conn.SessionOptions.ProtocolVersion = 3;
        // O Bind do System.DirectoryServices.Protocols ignora LdapConnection.Timeout (medido: pendura indefinidamente com o servidor pausado)
        // e definir SendTimeout antes do bind quebra a conexão. O prazo é imposto aqui; a thread presa é abandonada (vaza até o SO soltar o socket).
        var bind = Task.Run(() => conn.Bind(new NetworkCredential(options.UserDn(uid), passwordProvider())));
        try
        {
            if (!bind.Wait(options.Timeout))
                throw new LldapException(LldapErrorKind.Unavailable, $"Timeout no bind LDAP ({options.Timeout.TotalSeconds:0} s).");
            return conn;
        }
        catch (AggregateException a)
        {
            conn.Dispose();
            throw Map(a.InnerException ?? a);
        }
    }

    public void CheckBind() => Connect().Dispose();

    public IReadOnlyList<LdapUserEntry> SearchUsers(string filter)
    {
        using var conn = Connect();
        var response = (SearchResponse)Send(conn, new SearchRequest(options.PeopleDn, filter, SearchScope.OneLevel, "uid", "entryuuid", "mail", "memberof"));
        return response.Entries.Cast<SearchResultEntry>()
            .Select(e => new LdapUserEntry(First(e, "uid")!, First(e, "entryuuid"), First(e, "mail"), All(e, "memberof"))).ToList();
    }

    /// <summary>Membros (DN) de um grupo, lidos no ramo de grupos.</summary>
    public IReadOnlyList<string> GroupMembers(string groupName)
    {
        using var conn = Connect();
        var response = (SearchResponse)Send(conn, new SearchRequest(options.GroupsDn, $"(cn={EscapeFilterValue(groupName)})", SearchScope.OneLevel, "member"));
        return response.Entries.Cast<SearchResultEntry>().SelectMany(e => All(e, "member")).ToList();
    }

    /// <summary>Atributos de um usuário (nomes em minúsculas), para conferir o que o LDAP enxerga do que o GraphQL gravou.</summary>
    public IReadOnlyDictionary<string, string[]> UserAttributes(string targetUid, params string[] names)
    {
        using var conn = Connect();
        var response = (SearchResponse)Send(conn, new SearchRequest(options.PeopleDn, $"(uid={EscapeFilterValue(targetUid)})", SearchScope.OneLevel, names));
        var entry = response.Entries.Cast<SearchResultEntry>().FirstOrDefault();
        return entry is null ? new Dictionary<string, string[]>() : names.Where(entry.Attributes.Contains).ToDictionary(n => n, n => All(entry, n).ToArray());
    }

    /// <summary>Define a senha de <paramref name="targetUid"/>. A senha nunca sai por argumento de processo nem por log.</summary>
    public void SetPassword(string targetUid, string newPassword)
    {
        using var conn = Connect();
        // PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0] OCTET STRING, newPasswd [2] OCTET STRING }
        var value = BerConverter.Encode("{tsts}", 0x80, options.UserDn(targetUid), 0x82, newPassword);
        var response = (ExtendedResponse)Send(conn, new ExtendedRequest(PasswordModifyOid, value));
        if (response.ResultCode != ResultCode.Success)
            throw FromResult(response.ResultCode, response.ErrorMessage);
    }

    /// <summary>Verifica credenciais de um usuário final por bind (autenticação sem sessão).</summary>
    public static bool CanBind(LldapOptions options, string uid, string password)
    {
        try
        {
            using var conn = new LdapConnection(new LdapDirectoryIdentifier(options.Host, options.LdapPort)) { AuthType = AuthType.Basic, Timeout = options.Timeout };
            conn.SessionOptions.ProtocolVersion = 3;
            conn.Bind(new NetworkCredential(options.UserDn(uid), password));
            return true;
        }
        catch (LdapException e) when (e.ErrorCode == 49)
        {
            return false;
        }
        catch (Exception e)
        {
            throw Map(e);
        }
    }

    private static DirectoryResponse Send(LdapConnection conn, DirectoryRequest request)
    {
        try
        {
            return conn.SendRequest(request);
        }
        catch (LdapException l) when (l.ErrorCode == 81)
        {
            // Já autenticado: o servidor encerrou a conexão durante a operação. Pode ser negação de permissão ou queda; é ambíguo.
            throw new LldapException(LldapErrorKind.Unknown, $"LDAP: conexão encerrada pelo servidor durante a operação (erro {l.ErrorCode}: {l.Message}).", l);
        }
        catch (Exception e)
        {
            throw Map(e);
        }
    }

    private static string? First(SearchResultEntry e, string attr) => e.Attributes.Contains(attr) && e.Attributes[attr].Count > 0 ? Text(e.Attributes[attr][0]) : null;

    private static List<string> All(SearchResultEntry e, string attr)
        => e.Attributes.Contains(attr) ? e.Attributes[attr].Cast<object>().Select(Text).ToList() : [];

    private static string Text(object o) => o is byte[] b ? Encoding.UTF8.GetString(b) : o.ToString()!;

    private static LldapException FromResult(ResultCode code, string? message) => code switch
    {
        ResultCode.InsufficientAccessRights or ResultCode.UnwillingToPerform => new(LldapErrorKind.Forbidden, $"LDAP {code}: {message}"),
        ResultCode.NoSuchObject => new(LldapErrorKind.NotFound, $"LDAP {code}: {message}"),
        ResultCode.ConstraintViolation or ResultCode.InvalidAttributeSyntax or ResultCode.ProtocolError => new(LldapErrorKind.Invalid, $"LDAP {code}: {message}"),
        ResultCode.InappropriateAuthentication or ResultCode.AuthMethodNotSupported => new(LldapErrorKind.Unauthenticated, $"LDAP {code}"),
        _ => new(LldapErrorKind.Unknown, $"LDAP {code}: {message}"),
    };

    private static LldapException Map(Exception e) => e switch
    {
        LldapException l => l,
        DirectoryOperationException d => FromResult(d.Response.ResultCode, d.Response.ErrorMessage),
        LdapException { ErrorCode: 49 } => new(LldapErrorKind.Unauthenticated, "LDAP bind recusado (credencial inválida)."),
        LdapException { ErrorCode: 81 or 85 or -1 } l => new(LldapErrorKind.Unavailable, $"LLDAP inacessível (LDAP {l.ErrorCode}).", l),
        LdapException l => new(LldapErrorKind.Unknown, $"LDAP erro {l.ErrorCode}: {l.Message}", l),
        _ => new(LldapErrorKind.Unavailable, $"Falha de transporte LDAP: {e.GetType().Name}.", e),
    };
}
