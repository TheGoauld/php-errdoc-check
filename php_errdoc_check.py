#!/usr/bin/env python3
"""Harmless precondition check for CVE-2026-151113 (PHP Apache module, internal redirect use-after-free).

It does NOT trigger the flaw. It sends one ordinary bad request (HTTP/1.1 with no Host header, no body,
not addressed to a PHP script) and looks at the 400 answer:
  - Apache's stock 400 page          -> no PHP error page for 400: the demonstrated attack path is absent
  - a custom page with PHP markers    -> PHP answers 400 errors: precondition PRESENT, patch first
  - answered by a front end (CDN/WAF) -> cannot tell from outside
It cannot tell a patched server from an unpatched one. Combine with the PHP version.
Usage: php_errdoc_check.py [--http] [--user-agent UA] host [host ...]   (or -f file)
Only run it against systems you own or are authorised to test.
"""
import socket, ssl, sys
UA = "php-errdoc-check/1.0 (security research)"
def probe(host, port=443, tls=True):
    raw = f"GET /robots.txt HTTP/1.1\r\nUser-Agent: {UA}\r\nAccept: */*\r\nConnection: close\r\n\r\n".encode()
    s = socket.create_connection((host, port), timeout=10)
    if tls:
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        s = ctx.wrap_socket(s, server_hostname=host)
    s.sendall(raw); out = b""
    try:
        while len(out) < 20000:
            d = s.recv(4096)
            if not d: break
            out += d
    except Exception: pass
    s.close(); return out
def judge(out):
    if not out: return "no answer"
    head, _, body = out.partition(b"\r\n\r\n"); h = head.decode("latin1").lower(); status = h.split("\r\n")[0]
    if " 400" not in status: return f"not a 400 ({status[:40]}): a front end or virtual host default answered, cannot tell"
    server = next((l.split(":",1)[1].strip() for l in h.split("\r\n") if l.startswith("server:")), "")
    if "x-powered-by: php" in h or "phpsessid" in h: return f"PHP ANSWERS 400 ERRORS (server: {server}): precondition present"
    if b"Your browser sent a request that this server could not understand" in body and b"<title>400 Bad Request</title>" in body:
        return f"stock Apache 400 page (server: {server}): no PHP error page for 400"
    if "apache" not in server: return f"400 from '{server or 'unnamed server'}': not Apache or behind a front end, cannot tell"
    return f"custom 400 page on Apache without PHP markers (server: {server}): could be static or PHP with headers hidden, ask the owner"
if __name__ == "__main__":
    args = sys.argv[1:]; port, tls = 443, True
    if "--user-agent" in args:
        i = args.index("--user-agent"); UA = args[i + 1]; del args[i:i + 2]
    if args and args[0] == "--http": port, tls, args = 80, False, args[1:]
    if args and args[0] == "-f": args = [l.strip() for l in open(args[1]) if l.strip() and not l.startswith("#")]
    for hst in args:
        try: print(f"{hst}: {judge(probe(hst, port, tls))}")
        except Exception as e: print(f"{hst}: error {e!r}")
