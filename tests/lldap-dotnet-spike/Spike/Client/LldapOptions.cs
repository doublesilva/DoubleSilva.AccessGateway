namespace LldapDotnetSpike.Client;

/// <summary>Endereços e timeouts. As credenciais NÃO ficam aqui: cada cliente recebe um provedor que lê o segredo na hora do uso.</summary>
public sealed record LldapOptions(string Host, int HttpPort, int LdapPort, string BaseDn, TimeSpan Timeout)
{
    public string BaseUrl => $"http://{Host}:{HttpPort}";
    public string UserDn(string uid) => $"uid={uid},ou=people,{BaseDn}";
    public string PeopleDn => $"ou=people,{BaseDn}";
    public string GroupsDn => $"ou=groups,{BaseDn}";
}
