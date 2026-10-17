# Saldo360 em produção no Authelia (redirect OIDC)

**Estado: preparado; NÃO aplicado em produção.** A aplicação recria o `accessgateway-authelia` e precisa de `sudo` e da sua autorização.

## Diagnóstico (17/10, somente leitura no servidor)

| Item | Produção hoje |
|---|---|
| `https://saldo360.home.doublesilva.com/` pelo Caddy da Green (→ `127.0.0.1:5600`) | **200**: site já ativo, DNS local resolve para o servidor |
| Autorização OIDC do client `saldo360` com `redirect_uri=http://localhost:5173/signin-oidc` | aceito |
| Idem com `redirect_uri=https://saldo360.home.doublesilva.com/signin-oidc` | **recusado** (`consent/completion?error=invalid_request`): o redirect de produção não está cadastrado |
| `configuration.yml` ativo | presumido `0cf2f397…` (release `d940161`, sem o redirect); o roteiro confere o hash antes de alterar |

Ou seja: só falta o redirect de produção no client `saldo360` do Authelia. Caddy e DNS já estão prontos.

## Alterações no repositório

| Arquivo | Mudança |
|---|---|
| `authelia/configuration.yml` | redirect de produção (já existia desde `058f0fe`, sem aspas) agora entre aspas e comentário atualizado. Diferença para o ativo: **1 linha de comentário + 1 redirect** |
| `authelia/configuration.ldap.yml` | **o mesmo redirect** (faltava: no cutover para o LLDAP o Saldo360 perderia o login de produção) |
| `tests/tools/authelia_parity.py` | `GREEN_ONLY`: a paridade com a Blue aceita esta linha, acrescentada só na Green depois do cutover |
| `scripts/oidc-clients-check.sh` | verifica também o redirect de produção do Saldo360 |
| `docs/saldo360-oidc/run.sh` + `configuration.yml` | roteiro de produção com guardas por hash e a configuração a instalar |

## Testes direcionados

- `validate-local.sh authelia`: **4 PASS, 0 FAIL**. Cobre `validate-config` dos dois arquivos, paridade com a Blue e paridade LDAP. Antes da correção eram 2 falhas: a variante LDAP sem o redirect e a paridade com a Blue.
- `validate-local.sh e2e` (Caddy + Authelia reais em contêiner com a configuração do repositório): **30 PASS, 0 FAIL**. O `oidc-clients-check` passou de 9 para **10 verificações**, e a nova aceita o redirect de produção do Saldo360.
- O comando `validate-config` do roteiro (rootfs somente leitura, `/data` descartável) aceita a configuração nova e a anterior e recusa uma configuração quebrada. `shellcheck -S warning` limpo.
- O roteiro de produção em si não foi ensaiado de ponta a ponta fora do servidor. O `--check` é somente leitura e exercita tudo menos a recriação. O `--apply` reverte sozinho se o Authelia não ficar healthy.

## Roteiro (`docs/saldo360-oidc/run.sh`, SHA-256 `2475a079e464843b95e1cf96ad3af8f578fbe476d598b0a8e27cb988d8facc5e`)

- **`--check`** (não altera nada) confere:
  - o hash do arquivo novo (`7ebf7011…`) e do instalado (`0cf2f397…`);
  - que o diff tem exatamente o comentário e o redirect;
  - o `validate-config` com os **segredos reais** (rootfs somente leitura, sem rede);
  - que o Authelia está healthy e o backend é `file`;
  - o estado atual dos dois redirects.
- **`--apply`** faz, em ordem:
  1. Backup em `/root/authelia-configuration.yml.pre-saldo360`.
  2. Instala o arquivo preservando dono e modo.
  3. `docker compose up -d --no-deps --force-recreate authelia` e espera o healthy. Se falhar, **reverte sozinho**.
  4. Confere que o redirect de produção é **aceito** e o de desenvolvimento continua aceito.
  5. Roda o `oidc-clients-check` dos demais clients e confirma que Caddy e LLDAP não reiniciaram e que `saldo360.home` responde 200.
  6. Grava a evidência em `/root` com modo 600.
- **`--rollback`** restaura o arquivo anterior, recria o Authelia e confirma que o redirect volta a ser recusado.

**Efeito colateral:** a recriação do Authelia encerra **todas as sessões** (sessão em memória). Todos fazem login de novo, e por alguns segundos o login fica indisponível.
**Blue:** a configuração da Blue (alvo do rollback do cutover) não tem este redirect. Um rollback para a Blue tiraria o login de produção do Saldo360.

## Comandos (servidor)

```powershell
# estação
& "$env:WINDIR\System32\OpenSSH\scp.exe" docs\saldo360-oidc\run.sh docs\saldo360-oidc\configuration.yml home-server:/tmp/
```

```bash
cd /tmp
echo "2475a079e464843b95e1cf96ad3af8f578fbe476d598b0a8e27cb988d8facc5e  run.sh" | sha256sum -c -
echo "7ebf701142c5c897fb9f9bf2f31148f1e00fdf8596b597462b40605ccdeb7c9c  configuration.yml" | sha256sum -c -
sudo mkdir -m 700 -p /root/saldo360-oidc && sudo cp run.sh configuration.yml /root/saldo360-oidc/
sudo bash /root/saldo360-oidc/run.sh --check      # somente leitura
sudo bash /root/saldo360-oidc/run.sh --apply      # recria o Authelia (encerra as sessões)
# se precisar voltar:
sudo bash /root/saldo360-oidc/run.sh --rollback
```

Depois do `--apply`: o login em `https://saldo360.home.doublesilva.com` deve redirecionar para `auth.home.doublesilva.com` e voltar a `/signin-oidc`. O segredo do client continua sendo o atual (`saldo360.digest`, inalterado), e a aplicação precisa usar exatamente essa URL de callback.
