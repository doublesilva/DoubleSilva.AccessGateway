"""Cliente LDAP mínimo (bind simples + busca uid=<usuário>) para ver exatamente o que o LLDAP entrega ao Authelia.
Uso: python ldapsearch.py HOST BIND_DN SENHA BASE UID [atributo ...]   (sem atributos = todos os de usuário)"""
import socket, sys


def tlv(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 128 else (b"\x81" + bytes([n]) if n < 256 else b"\x82" + n.to_bytes(2, "big"))
    return bytes([tag]) + ln + body


def integer(v):
    return tlv(2, v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big"))


def octets(s):
    return tlv(4, s.encode() if isinstance(s, str) else s)


def parse(buf, i=0):
    tag = buf[i]; n = buf[i + 1]; i += 2
    if n & 0x80:
        k = n & 0x7F; n = int.from_bytes(buf[i:i + k], "big"); i += k
    return tag, buf[i:i + n], i + n


def children(body):
    out, i = [], 0
    while i < len(body):
        t, b, i = parse(body, i)
        out.append((t, b))
    return out


def recv_msgs(s):
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
        i = 0
        msgs = []
        try:
            while i < len(data):
                t, b, j = parse(data, i)
                msgs.append(b); i = j
        except IndexError:
            continue
        if any(children(m)[1][0] == 0x65 for m in msgs):   # SearchResultDone
            return msgs


def main():
    host, dn, pw, base, uid = sys.argv[1:6]
    want = sys.argv[6:]
    s = socket.create_connection((host, 3890), timeout=10)
    s.sendall(tlv(0x30, integer(1) + tlv(0x60, integer(3) + octets(dn) + tlv(0x80, pw.encode()))))
    r = recv_msgs_bind(s)
    flt = tlv(0xA3, octets("uid") + octets(uid))
    req = tlv(0x63, octets(base) + tlv(0x0A, b"\x02") + tlv(0x0A, b"\x00") + integer(0) + integer(10) + tlv(1, b"\x00") + flt + tlv(0x30, b"".join(octets(a) for a in want)))
    s.sendall(tlv(0x30, integer(2) + req))
    for m in recv_msgs(s):
        c = children(m)
        if c[1][0] == 0x64:                       # SearchResultEntry
            parts = children(c[1][1])
            print("dn:", parts[0][1].decode())
            for _, attr in children(parts[1][1]):
                name, vals = children(attr)
                print(f"  {name[1].decode()}: {[v[1].decode(errors='replace') for v in children(vals[1])]}")


def recv_msgs_bind(s):
    d = s.recv(4096)
    t, b, _ = parse(d)
    code = children(children(b)[1][1])[0][1]
    if code != b"\x00":
        sys.exit(f"bind falhou: {code!r}")
    return d


main()
