"""Compara a configuração do Authelia da Blue (segredos omitidos) com o template da Green.

Uso: python authelia_parity.py blue-configuration.redacted.yml green-configuration.yml

Comparação linha a linha, preservando indentação, depois de remover comentários e linhas vazias e de neutralizar
os valores de client_secret (inline na Blue, referência a arquivo na Green). As únicas outras diferenças permitidas
são as trocas de caminho /config → /data listadas em ALLOWED. Sai com 0 se equivalentes.
"""
import difflib
import re
import sys

ALLOWED = {
    "    path: '/config/users_database.yml'": "    path: '/data/users_database.yml'",
    "    path: '/config/db.sqlite3'": "    path: '/data/db.sqlite3'",
    "    filename: '/config/notification.txt'": "    filename: '/data/notification.txt'",
}
# Linhas acrescentadas só na Green depois do cutover (a Blue, alvo de rollback, não as tem).
GREEN_ONLY = {
    "          - 'https://saldo360.home.doublesilva.com/signin-oidc'",   # Saldo360 em produção
}
# T09.10.8: audience do perfil compartilhado e access token JWT do cliente saldo360 (a Blue não tem). Removido como SEQUÊNCIA exata (nunca linha a linha: outros clientes
# usam as mesmas chaves com outros valores).
SALDO360_PROFILE = [
    "        audience:",
    "          - 'accessgateway-profile'",
    "        requested_audience_mode: 'implicit'",
    "        access_token_signed_response_alg: 'RS256'",
]


# T10.1: ramo SMTP do notificador, opcional por ambiente (a Blue só tem o de arquivo). Também só como sequência exata.
SMTP_NOTIFIER = [
    "  smtp:",
    "    address: '{{ env \"GATEWAY_SMTP_ADDRESS\" }}'",
    "    username: '{{ env \"GATEWAY_SMTP_USERNAME\" }}'",
    "    password: '{{ secret \"/secrets/SMTP_PASSWORD\" | replace \"'\" \"''\" }}'",
    "    sender: '{{ env \"GATEWAY_SMTP_SENDER\" }}'",
    "    subject: '[Access Gateway] {title}'",
    "  disable_startup_check: true",
]

# T10.2: tamanho mínimo da senha (a Blue não tem política). Sequência exata: mudar o mínimo ou desligar a política reprova.
PASSWORD_POLICY = [
    "password_policy:",
    "  standard:",
    "    enabled: true",
    "    min_length: 12",
    "    require_uppercase: false",
    "    require_lowercase: false",
    "    require_number: false",
    "    require_special: false",
]


def drop_sequence(green, sequence):
    out, i = [], 0
    while i < len(green):
        if green[i : i + len(sequence)] == sequence:
            i += len(sequence)
            continue
        out.append(green[i])
        i += 1
    return out
SECRET = re.compile(r"^(\s*client_secret:).*$")


def normalize(path, allowed):
    lines = []
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\r\n").rstrip()
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            line = SECRET.sub(r"\1 <SECRET>", line)
            lines.append(allowed.get(line, line))
    return lines


def drop_accessgateway(green):
    """T09.10.6: remove os acréscimos exclusivos da Green para o BFF do AccessGateway (claims_policy 'accessgateway' e o cliente
    'gateway-admin-bff', sempre no fim do arquivo). A Blue (alvo de rollback) não os tem; nada mais pode diferir."""
    out, i = [], 0
    while i < len(green):
        if green[i] == "      accessgateway:":
            i += 3  # nome da política + access_token + '- groups'
            continue
        if green[i] == "      - client_id: 'gateway-admin-bff'":
            break  # o cliente é o último bloco do arquivo
        out.append(green[i])
        i += 1
    return out


def main():
    blue = normalize(sys.argv[1], ALLOWED)       # Blue com os caminhos já trocados pelos da Green
    green = [l for l in normalize(sys.argv[2], {}) if l not in GREEN_ONLY]
    green = drop_sequence(green, SALDO360_PROFILE)
    green = drop_sequence(green, SMTP_NOTIFIER)
    if not any(green[i : i + len(PASSWORD_POLICY)] == PASSWORD_POLICY for i in range(len(green))):
        print("DIFERENTE: password_policy ausente ou diferente do esperado (mínimo de 12 caracteres)")
        return 1
    green = drop_sequence(green, PASSWORD_POLICY)
    green = drop_accessgateway(green)
    delta = list(difflib.unified_diff(blue, green, "blue", "green", lineterm="", n=1))
    if delta:
        print("DIFERENTE:")
        print("\n".join(delta))
        return 1
    clients = [l.split("'")[1] for l in green if "client_id:" in l]
    print(f"IGUAL: {len(green)} linhas significativas; clients {clients}; "
          f"diferenças permitidas: {len(ALLOWED)} caminhos /data + client_secret em arquivo")
    return 0


if __name__ == "__main__":
    sys.exit(main())
