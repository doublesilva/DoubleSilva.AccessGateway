using AccessGateway.Identity.Worker;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// Saúde sem HTTP: `dotnet AccessGateway.Identity.Worker.dll --healthcheck` lê o arquivo de saúde (usado pelo HEALTHCHECK do contêiner e por monitores futuros).
if (args.Contains("--healthcheck", StringComparer.Ordinal)) return HealthCheck.Run(args);

var builder = Host.CreateApplicationBuilder(args);
ProvisioningOptions options;
try
{
    options = builder.Configuration.GetSection(ProvisioningOptions.Section).Get<ProvisioningOptions>() ?? new ProvisioningOptions();
}
catch (InvalidOperationException e)
{
    Console.Error.WriteLine($"Configuração inválida: {e.Message}");
    return 78;
}

var errors = ProvisioningOptionsValidator.Validate(options);
if (errors.Count > 0)
{
    foreach (var error in errors) Console.Error.WriteLine($"Configuração inválida: {error}");
    return 78; // EX_CONFIG: nada foi aberto (banco, diretório)
}

builder.Logging.ClearProviders();
builder.Logging.AddSimpleConsole(o =>
{
    o.SingleLine = true;
    o.TimestampFormat = "yyyy-MM-ddTHH:mm:ss.fffZ ";
    o.UseUtcTimestamp = true;
});
builder.Services.Configure<HostOptions>(h => h.ShutdownTimeout = TimeSpan.FromSeconds(options.ShutdownGraceSeconds + 15));
builder.Services.AddSingleton(options);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton(sp => new WorkerHealth(sp.GetRequiredService<TimeProvider>(), options.Enabled, options.PollIntervalSeconds, options.StallSeconds));
builder.Services.AddSingleton<Func<IWorkerRuntime>>(sp => () => new ProvisioningRuntime(options, sp.GetRequiredService<ILoggerFactory>().CreateLogger("AccessGateway.Identity.Worker.Runtime"), sp.GetRequiredService<TimeProvider>()));
builder.Services.AddHostedService<ProvisioningWorkerService>();

using var host = builder.Build();
await host.RunAsync();
return Environment.ExitCode;
