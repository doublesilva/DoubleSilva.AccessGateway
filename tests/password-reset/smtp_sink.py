"""SMTP fictício do laboratório (T10.2): TLS implícito na 465, exige AUTH e grava cada mensagem em /mail. Não entrega nada."""
import itertools, os, socketserver, ssl

SEQ = itertools.count(1)
CTX = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
CTX.load_cert_chain("/tls/public.crt", "/tls/private.pem")


class Sink(socketserver.StreamRequestHandler):
    def setup(self):
        self.request = CTX.wrap_socket(self.request, server_side=True)
        super().setup()

    def say(self, line):
        self.wfile.write(line.encode() + b"\r\n")

    def handle(self):
        auth, rcpt = False, ""
        self.say("220 smtp lab")
        while raw := self.rfile.readline():
            line = raw.decode(errors="replace").strip()
            verb = line[:4].upper()
            if verb == "EHLO":
                self.say("250-smtp"); self.say("250-8BITMIME"); self.say("250 AUTH PLAIN LOGIN")
            elif verb == "AUTH":
                parts = line.split()
                prompts = [] if len(parts) == 3 else ["334 "] if parts[1].upper() == "PLAIN" else ["334 VXNlcm5hbWU6", "334 UGFzc3dvcmQ6"]
                for p in prompts:
                    self.say(p); self.rfile.readline()
                auth = True
                self.say("235 ok")
            elif verb in ("MAIL", "RCPT", "DATA") and not auth:
                self.say("530 authentication required")
            elif verb == "RCPT":
                rcpt = line[line.find("<") + 1:line.find(">")]
                self.say("250 ok")
            elif verb == "DATA":
                self.say("354 go")
                body = b""
                while (part := self.rfile.readline()) not in (b".\r\n", b""):
                    body += part[1:] if part.startswith(b"..") else part
                name = f"/mail/{next(SEQ):04d}"
                with open(name + ".tmp", "wb") as f:
                    f.write(b"X-Lab-Rcpt: " + rcpt.encode() + b"\r\n" + body)
                os.rename(name + ".tmp", name + ".eml")
                self.say("250 queued")
            elif verb == "QUIT":
                self.say("221 bye")
                return
            else:
                self.say("250 ok")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = daemon_threads = True


Server(("0.0.0.0", 465), Sink).serve_forever()
