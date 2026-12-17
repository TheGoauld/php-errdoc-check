# php-errdoc-check

A harmless precondition check for **CVE-2026-151113** (GHSA-6mvj-rw88-vq2q), the use-after-free in PHP's Apache module (`mod_php`) fixed on 17 December 2026 in PHP 8.2.37, 8.3.38, 8.4.29, 8.5.14 and 8.6.1.

The demonstrated attack path needs two things besides an unpatched PHP:

1. PHP runs inside Apache (`mod_php`), not PHP-FPM or CGI.
2. Apache's error page for status 400 is itself a PHP script, for example `ErrorDocument 400 /err.php`.

This script checks the second point from outside. It **does not trigger the flaw** and **cannot tell a patched server from an unpatched one**. There is no safe remote way to do that: the request that distinguishes them corrupts memory and kills an Apache worker.

## What it sends

One request per host: `GET /robots.txt HTTP/1.1` with no `Host` header and no body. Apache answers that with 400. The request is not an upload and is not addressed to a PHP script, so on a vulnerable server PHP only runs once, as the error page, which is its normal job.

## What it reports

| Answer | Meaning |
|---|---|
| `PHP ANSWERS 400 ERRORS` | The 400 page carries `X-Powered-By: PHP` or a `PHPSESSID` cookie. Precondition present: patch first. |
| `stock Apache 400 page` | Apache's built-in page. No PHP error page for 400, so the demonstrated path is absent. |
| `custom 400 page on Apache without PHP markers` | Could be a static page, or PHP with headers hidden (`expose_php = Off`). Check the configuration. |
| `not Apache or behind a front end` / `not a 400` | A CDN, load balancer or firewall answered. Cannot tell from outside. |

A "stock" answer covers only the 400 path. The advisory describes other internal-redirect paths (a PHP page for status 500, `virtual()`, `mod_cache`) that depend on the application. Upgrading PHP is the fix; this only helps decide what to patch first.

## Use

```
python3 php_errdoc_check.py example.org www.example.org
python3 php_errdoc_check.py --http example.org          # port 80, no TLS
python3 php_errdoc_check.py -f hosts.txt
python3 php_errdoc_check.py --user-agent "my-team-scan/1.0" example.org
```

Python 3.8 or later, standard library only. Run it only against systems you own or are authorised to test.

## Checking on the server itself

This is more reliable than any remote check:

```
php -v                                   # below the fixed version for your branch?
apachectl -M | grep -i php               # php_module listed = mod_php
grep -ri "ErrorDocument" /etc/apache2 /etc/httpd 2>/dev/null | grep -i "\.php"
```

## Tested

In a lab with Apache and PHP 8.3.37 and 8.3.38: reports the PHP error page on both, reports the stock page when the setting is absent, and causes no worker crash.
