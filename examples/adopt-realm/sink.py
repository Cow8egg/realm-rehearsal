"""Receives what Keycloak sends to its mail server, directory and partner login.

Keycloak never shows a stored secret again. The only way to know which one it holds is to let it
use the secret, so these three servers answer just enough and remember what arrived.
"""

import base64
import hashlib
import http.client
import re
import secrets
import socketserver
import subprocess
import sys
import threading
import urllib.parse


def address():
    """An address of this machine that containers can reach and the network cannot."""
    if sys.platform == "darwin":
        return "127.0.0.1"
    template = "{{(index .IPAM.Config 0).Gateway}}"
    command = ["docker", "network", "inspect", "bridge", "-f", template]
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


class Sink:
    """One listening port for each protocol. received holds the latest bytes."""

    host = "host.docker.internal"

    def __init__(self):
        self.received, self.port = {}, {}
        for name, talk in (("smtp", self.smtp), ("ldap", self.ldap), ("http", self.http)):
            methods = {"handle": lambda connection, talk=talk: talk(connection), "timeout": 10}
            handler = type(name, (socketserver.StreamRequestHandler,), methods)
            # The default queue of 5 waiting connections overflows when Keycloak is busy.
            options = {"daemon_threads": True, "request_queue_size": 128}
            server = type(name, (socketserver.ThreadingTCPServer,), options)((address(), 0), handler)
            self.port[name] = server.server_address[1]
            threading.Thread(target=server.serve_forever, daemon=True).start()

    def smtp(self, connection):
        def say(line):
            connection.wfile.write(line + b"\r\n")

        say(b"220 sink")
        for line in connection.rfile:
            verb = line[:4].upper()
            if verb == b"EHLO":
                say(b"250-sink\r\n250 AUTH PLAIN")
            elif verb == b"AUTH":
                self.received["smtp"] = base64.b64decode(line.split()[2]).split(b"\0")[-1]
                say(b"235 ok")
            elif verb == b"DATA":
                say(b"354 go on")
                while connection.rfile.readline().strip() != b".":
                    pass
                say(b"250 ok")
            elif verb == b"QUIT":
                return say(b"221 bye")
            else:
                say(b"250 ok")

    def ldap(self, connection):
        """An empty directory. Keycloak looks up every user here and fails if it gets no answer."""
        read = connection.rfile.read
        while len(head := read(2)) == 2:
            length = head[1]
            if length > 127:
                length = int.from_bytes(read(length - 128), "big")
            message = read(length)
            # A message is its number, the operation and possibly controls.
            number, operation = message[:2 + message[1]], message[2 + message[1]]
            if operation == 0x60:
                # A simple bind carries the password as it is.
                self.received["ldap"] = message
            answer = {0x60: 0x61, 0x63: 0x65}.get(operation)
            if answer is None:
                return
            # Success, with neither a name nor a text. For a search it ends the empty result.
            body = number + bytes([answer, 7, 0x0A, 1, 0, 4, 0, 4, 0])
            connection.wfile.write(bytes([0x30, len(body)]) + body)

    def http(self, connection):
        length = 0
        for line in connection.rfile:
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
            if not line.strip():
                break
        form = urllib.parse.parse_qs(connection.rfile.read(length).decode())
        self.received["http"] = form.get("client_secret", [""])[0].encode()
        connection.wfile.write(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")

    def used(self, kc):
        """Makes Keycloak use its stored mail, directory and partner secrets and returns them."""
        self.received.clear()
        mask = "**********"
        root = kc.call("GET", "/master/users?username=root")[0]
        kc.call("PUT", f"/master/users/{root['id']}", {**root, "email": "root@example.test"})
        kc.call("POST", "/acme/testSMTPConnection", {**kc.get("/acme")["smtpServer"], "password": mask})
        directory = next(c for c in kc.get("/acme/components") if c["providerId"] == "ldap")
        settings = {key: value[0] for key, value in directory["config"].items() if value}
        kc.attempt("POST", "/acme/testLDAPConnection", {
            "action": "testAuthentication", "componentId": directory["id"], "bindCredential": mask,
            **{key: settings.get(key) for key in ("connectionUrl", "bindDn", "authType")}})
        self.partner_login(kc.url)
        return dict(self.received)

    def partner_login(self, url):
        """Walks through the start of a browser login up to Keycloak's call to the partner."""
        server = http.client.HTTPConnection(url.removeprefix("http://"), timeout=30)
        cookies, verifier = {}, secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())

        def visit(target):
            sent = "; ".join(f"{name}={value}" for name, value in cookies.items())
            server.request("GET", target, headers={"Cookie": sent})
            reply = server.getresponse()
            reply.read()
            for cookie in reply.headers.get_all("Set-Cookie") or []:
                name, value = cookie.split(";")[0].split("=", 1)
                cookies[name] = value
            return reply.headers.get("Location", "")

        location = visit("/realms/acme/protocol/openid-connect/auth?" + urllib.parse.urlencode({
            "client_id": "portal", "response_type": "code", "scope": "openid",
            "redirect_uri": "https://portal.example.test/back", "kc_idp_hint": "partner",
            "code_challenge_method": "S256", "code_challenge": challenge.decode().rstrip("=")}))
        while location.startswith(url):
            location = visit(location.removeprefix(url))
        state = re.search(r"[?&]state=([^&]+)", location)
        if not state:
            raise SystemExit("FAILED: Keycloak did not redirect to the partner")
        visit(f"/realms/acme/broker/partner/endpoint?code=any&state={state.group(1)}")

