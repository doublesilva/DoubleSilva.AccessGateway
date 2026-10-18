using System.DirectoryServices.Protocols;
using System.Net;
using System.Text;
using AccessGateway.Lldap.Graph;

namespace AccessGateway.Lldap;

/// <summary>
/// <see cref="ILdapPasswordService"/> por LDAP Password Modify (RFC 3062). Uma conexão por operação, fechada ao fim (sem conexão administrativa
/// persistente). O prazo é imposto aqui porque o <c>Bind</c> do System.DirectoryServices.Protocols ignora o timeout (T09.4.1): a chamada roda numa
/// thread própria e é abandonada no prazo; um semáforo conta também as abandonadas, limitando o acúmulo contra um servidor pendurado.
/// </summary>
public sealed class LdapPasswordClient : ILdapPasswordService, IDisposable
{
    private const string PasswordModifyOid = "1.3.6.1.4.1.4203.1.11.1";

    private readonly LdapPasswordOptions _options;
    private readonly SemaphoreSlim _slots;

    public LdapPasswordClient(LdapPasswordOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        _options = options;
        _slots = new SemaphoreSlim(options.MaxPendingOperations, options.MaxPendingOperations);
    }

    public async Task SetPasswordAsync(string userId, string newPassword, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(userId)) throw new ArgumentException("Valor obrigatório.", nameof(userId));
        ArgumentNullException.ThrowIfNull(newPassword);
        var account = DnOf(_options.UserName);
        var target = DnOf(userId);
        var secret = await _options.Password.GetSecretAsync(cancellationToken);
        await RunAsync("SetPassword", true, phase =>
        {
            using var conn = Bind(phase, "SetPassword", true, account, secret);
            // PasswdModifyRequestValue ::= SEQUENCE { userIdentity [0] OCTET STRING, newPasswd [2] OCTET STRING }
            var value = BerConverter.Encode("{tsts}", 0x80, target, 0x82, newPassword);
            phase.RequestSent = true;
            try
            {
                var response = (ExtendedResponse)conn.SendRequest(new ExtendedRequest(PasswordModifyOid, value));
                if (response.ResultCode != ResultCode.Success) throw FromResult(response.ResultCode, response.ErrorMessage);
            }
            catch (DirectoryOperationException e)
            {
                throw FromResult(e.Response.ResultCode, e.Response.ErrorMessage);
            }
            catch (LdapException e)
            {
                // Ambíguo: com a conta já autenticada, o LLDAP também encerra a conexão ao negar (T09.4.1).
                throw new LldapException(LldapErrorKind.OutcomeUnknown, "SetPassword", WriteOutcome.Unknown, inner: e);
            }

            return true;
        }, cancellationToken);
    }

    public async Task<bool> VerifyPasswordAsync(string userId, string password, CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(userId)) throw new ArgumentException("Valor obrigatório.", nameof(userId));
        ArgumentNullException.ThrowIfNull(password);
        var dn = DnOf(userId);
        try
        {
            return await RunAsync("VerifyPassword", false, phase =>
            {
                using var conn = Bind(phase, "VerifyPassword", false, dn, password);
                return true;
            }, cancellationToken);
        }
        catch (LldapException e) when (e.Kind == LldapErrorKind.InvalidCredentials)
        {
            return false;
        }
    }

    public void Dispose() => _slots.Dispose();

    private async Task<T> RunAsync<T>(string operation, bool isWrite, Func<Phase, T> work, CancellationToken ct)
    {
        if (!await _slots.WaitAsync(_options.Timeout, ct))
            throw Failures.Simple(LldapErrorKind.Unavailable, operation, isWrite); // operações pendentes demais: nada foi enviado

        var phase = new Phase();
        Task<T> task;
        try
        {
            task = Task.Run(() => work(phase), CancellationToken.None);
        }
        catch
        {
            _slots.Release();
            throw;
        }

        // O slot só volta quando a thread termina de fato, mesmo que o chamador já tenha desistido (e observa a falha, se houver).
        _ = task.ContinueWith(t =>
        {
            _ = t.Exception;
            _slots.Release();
        }, TaskScheduler.Default);

        try
        {
            return await task.WaitAsync(_options.Timeout, ct);
        }
        catch (TimeoutException)
        {
            throw Failures.Timeout(operation, isWrite, phase.RequestSent);
        }
    }

    private LdapConnection Bind(Phase phase, string operation, bool isWrite, string dn, string password)
    {
        _ = phase;
        LdapConnection? conn = null;
        try
        {
            if (_options.UseTls) OpenLdapTlsPolicy.EnsureStrictSan(); // SAN obrigatório (a libldap recairia no CN); falha fechada
            conn = new LdapConnection(new LdapDirectoryIdentifier(_options.Host, _options.Port)) { AuthType = AuthType.Basic, Timeout = _options.Timeout };
            conn.SessionOptions.ProtocolVersion = 3;
            // Sem VerifyServerCertificate: vale a validação padrão do sistema. Nunca aceitamos certificado inválido.
            if (_options.UseTls) conn.SessionOptions.SecureSocketLayer = true;
            conn.Bind(new NetworkCredential(dn, password));
            return conn;
        }
        catch (LdapException e) when (e.ErrorCode == 49)
        {
            conn?.Dispose();
            throw Failures.Simple(LldapErrorKind.InvalidCredentials, operation, isWrite);
        }
        catch (Exception e) when (IsNativeLibraryMissing(e))
        {
            conn?.Dispose();
            // Erro de implantação, não de rede: não pode parecer "serviço indisponível".
            throw new InvalidOperationException("A biblioteca nativa de LDAP (libldap) não está disponível neste ambiente.");
        }
        catch (InvalidOperationException)
        {
            conn?.Dispose();
            throw; // política TLS não aplicável neste ambiente: erro de implantação, não "indisponível"
        }
        catch (Exception e)
        {
            conn?.Dispose();
            throw Failures.Simple(LldapErrorKind.Unavailable, operation, isWrite, e); // nada foi enviado antes do bind
        }
    }

    private static bool IsNativeLibraryMissing(Exception e)
        => e is DllNotFoundException or PlatformNotSupportedException or EntryPointNotFoundException
            || (e is TypeInitializationException { InnerException: { } inner } && IsNativeLibraryMissing(inner));

    private static LldapException FromResult(ResultCode code, string? message)
    {
        var kind = code switch
        {
            ResultCode.InsufficientAccessRights => LldapErrorKind.PermissionDenied,
            ResultCode.NoSuchObject => LldapErrorKind.NotFound,
            _ when message is not null && message.Contains("EntityNotFound", StringComparison.Ordinal) => LldapErrorKind.NotFound,
            _ => LldapErrorKind.Rejected,
        };
        return new LldapException(kind, "SetPassword", WriteOutcome.NotApplied);
    }

    private string DnOf(string uid) => $"uid={EscapeDnValue(uid)},ou=people,{_options.BaseDn}";

    /// <summary>Escape de valor de DN (RFC 4514): impede que um userId altere a estrutura do DN.</summary>
    internal static string EscapeDnValue(string value)
    {
        var sb = new StringBuilder(value.Length + 4);
        for (var i = 0; i < value.Length; i++)
        {
            var c = value[i];
            var special = c is ',' or '+' or '"' or '\\' or '<' or '>' or ';' or '=' or '\0'
                          || (i == 0 && c is ' ' or '#') || (i == value.Length - 1 && c == ' ');
            if (special) sb.Append('\\');
            sb.Append(c);
        }

        return sb.ToString();
    }

    private sealed class Phase
    {
        private volatile bool _requestSent;

        public bool RequestSent
        {
            get => _requestSent;
            set => _requestSent = value;
        }
    }
}
