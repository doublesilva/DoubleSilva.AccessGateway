namespace AccessGateway.Lldap;

/// <summary>
/// Origem de um segredo. É consultada a cada login/bind, para que a rotação do arquivo valha sem reiniciar o processo.
/// A biblioteca não guarda o valor além da chamada.
/// </summary>
public interface ISecretSource
{
    ValueTask<string> GetSecretAsync(CancellationToken cancellationToken = default);
}

/// <summary>Lê o segredo de um arquivo (Docker/Kubernetes secret). Remove só a quebra de linha final.</summary>
public sealed class FileSecretSource(string path) : ISecretSource
{
    public async ValueTask<string> GetSecretAsync(CancellationToken cancellationToken = default)
    {
        string text;
        try
        {
            text = await File.ReadAllTextAsync(path, cancellationToken);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException("Não foi possível ler o arquivo de segredo configurado.");
        }

        text = text.TrimEnd('\r', '\n');
        return text.Length > 0 ? text : throw new InvalidOperationException("O arquivo de segredo configurado está vazio.");
    }

    public override string ToString() => nameof(FileSecretSource);
}

/// <summary>Segredo em memória, para testes. Não use em produção.</summary>
public sealed class StaticSecretSource(string value) : ISecretSource
{
    public ValueTask<string> GetSecretAsync(CancellationToken cancellationToken = default) => ValueTask.FromResult(value);

    public override string ToString() => nameof(StaticSecretSource);
}
