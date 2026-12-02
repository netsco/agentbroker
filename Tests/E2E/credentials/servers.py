#!/usr/bin/env python3
"""Local test targets for AgentBroker's git helper and HTTP proxy. Nothing leaves this Mac.

  servers.py DIR GIT_PASSWORD API_TOKEN

Starts, on 127.0.0.1 with free ports:
  * a git smart-HTTP server (git http-backend) over DIR/git, needing Basic auth agent:GIT_PASSWORD;
  * an API that answers JSON only with "Authorization: Bearer API_TOKEN", echoing the method,
    path and whether the credential was right, and returning the token in one response
    (/allowed/echo-token) so the proxy's masking can be checked.
Writes DIR/ports.json, then serves until killed.
"""
import base64, http.server, json, os, subprocess, sys, threading

root, git_password, api_token = sys.argv[1], sys.argv[2], sys.argv[3]
git_root = os.path.join(root, "git")


class Git(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def handle_any(self):
        want = "Basic " + base64.b64encode(f"agent:{git_password}".encode()).decode()
        if self.headers.get("Authorization") != want:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="e2e"')
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        path, _, query = self.path.partition("?")
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n) if n else b""
        env = dict(os.environ, GIT_PROJECT_ROOT=git_root, GIT_HTTP_EXPORT_ALL="1", REMOTE_USER="agent",
                   REQUEST_METHOD=self.command, PATH_INFO=path, QUERY_STRING=query,
                   CONTENT_TYPE=self.headers.get("Content-Type", ""), CONTENT_LENGTH=str(len(body)))
        if self.headers.get("Content-Encoding"):
            env["HTTP_CONTENT_ENCODING"] = self.headers["Content-Encoding"]
        out = subprocess.run(["git", "http-backend"], input=body, env=env, capture_output=True).stdout
        head, _, payload = out.partition(b"\r\n\r\n")
        status = 200
        headers = []
        for line in head.decode().split("\r\n"):
            k, _, v = line.partition(":")
            if k.lower() == "status":
                status = int(v.strip().split()[0])
            elif k:
                headers.append((k, v.strip()))
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = handle_any


class API(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def handle_any(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode(errors="replace") if n else ""
        ok = self.headers.get("Authorization") == f"Bearer {api_token}"
        if self.path.startswith("/allowed/redirect"):
            self.send_response(302)
            self.send_header("Location", "https://example.invalid/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        reply = {"method": self.command, "path": self.path, "authorised": ok, "body": body,
                 "client_sent_auth": self.headers.get("X-Client-Auth-Seen", "")}
        if self.path.startswith("/allowed/echo-token"):
            reply["token"] = api_token
        data = json.dumps(reply).encode()
        self.send_response(200 if ok else 401)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = handle_any


def serve(handler):
    s = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s.server_address[1]


ports = {"git": serve(Git), "api": serve(API)}
with open(os.path.join(root, "ports.json"), "w") as f:
    json.dump(ports, f)
print(json.dumps(ports), flush=True)
threading.Event().wait()
