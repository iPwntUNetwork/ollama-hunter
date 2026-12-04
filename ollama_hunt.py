#!/usr/bin/env python3
"""Find no-auth Ollama endpoints via LeakIX (OllamaPlugin) and/or IP-block port
scans; prefer decent-size completion models that serve context.

Targets come from LeakIX plugin findings (IP and vhost/domain), a domain list,
and optional CIDR scans. Probes handle both plain HTTP and TLS (self-signed
certs included, vhost/SNI preferred).

LeakIX API key comes from LEAKIX_KEY (or LEAKIX_API_KEY), or --api-key.

This file intentionally contains no backslash escapes in string literals.
"""
import argparse
import gzip
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

BASE = "https://leakix.net"
DEFAULT_PORT = 11434
DEFAULT_QUERY = "+plugin:OllamaPlugin"
UA = "ollama-hunt/1.7"
TLS_PORTS = (443, 8443, 9443)
DEFAULT_DOMAIN_PORTS = (443, 11434)

GZIP_MAGIC = bytes((0x1F, 0x8B))
BOM = bytes((0xEF, 0xBB, 0xBF))
DOMAIN_RE = re.compile("[a-z0-9]([a-z0-9.-]*[a-z0-9])?")

EMBED_HINTS = ("embed", "bge", "nomic", "minilm", "mxbai", "gte-", "e5-")
CODE_HINTS = ("code", "coder", "starcoder", "codellama", "deepseek-coder", "wizardcoder")

# Junk that technically answers but is not worth a slot: toy models, sub-1.5B
# stubs, and half-broken community finetunes.
UNWANTED_HINTS = (
    "ghost", "smollm", "probe", "tiny", "tinydolphin", "dolphin-phi",
    "orca-mini", "stablelm", "granite3.1-moe",
    "llama3.2:1b", "llama3.2:3b", "gemma:2b", "gemma2:2b", "phi3:mini",
    "qwen2.5:0.5b", "qwen2.5:1.5b", "deepseek-r1:1.5b", "deepseek-r1:7b",
)

# --full-hunt plan: (set, label, scope, query). Scope travels with the query so
# banner/body searches always hit service scope and plugin hits leak scope.
FULL_HUNT_QUERIES = (
    ("plugin", "plugin", "leak", "+plugin:OllamaPlugin"),
    ("banner", "root-banner", "service", '+http.body:"Ollama is running"'),
    ("port", "port-plain", "service", "+port:11434 -transport:tls"),
    ("api", "tags-params", "service", '+http.body:"parameter_size"'),
    ("api", "version", "service", '+port:11434 +http.body:"version"'),
    ("api", "tags-quant", "service", '+http.body:"quantization_level"'),
    ("api", "tags-digest", "service",
     '+http.body:"modified_at" +http.body:"digest"'),
    ("port", "port-tls", "service", "+port:11434 +transport:tls"),
    ("host", "hostname", "service", "+host:ollama"),
    ("host", "cert", "service", '+ssl:"ollama"'),
    ("frontend", "title-ollama", "service", '+http.title:"Ollama"'),
    ("frontend", "title-openwebui", "service", '+http.title:"Open WebUI"'),
)

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE

GB_RE = re.compile("([0-9.]+)[ ]*(GB|MB)[ ]*total", re.I)
VER_RE = re.compile("Ollama[ ]+([0-9][0-9A-Za-z.-]*)")


def fetch(url, timeout, data=None, headers=None):
    req = urllib.request.Request(url, data=data, headers=headers or {})
    ctx = SSL_CTX if url.startswith("https://") else None
    return urllib.request.urlopen(req, timeout=timeout, context=ctx)


def public_url(base):
    """scheme://host:port -> scheme://host, omitting the scheme default port."""
    scheme, _, rest = base.partition("://")
    host, _, port = rest.rpartition(":")
    if not host:
        return base
    if (scheme == "https" and port == "443") or (scheme == "http" and port == "80"):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def url_key(url):
    """https://host[:port] -> host:port, filling in the scheme default port."""
    scheme, _, rest = url.partition("://")
    if not rest:
        return url
    host, _, port = rest.rpartition(":")
    if not host:
        host, port = rest, ""
    if not port:
        port = "443" if scheme == "https" else "80"
    return f"{host}:{port}"


def parse_limit(value):
    if not value:
        return None
    m = re.fullmatch("([0-9.]+)[ ]*(ms|s|m)?", str(value).strip())
    if not m:
        return None
    n, unit = float(m.group(1)), (m.group(2) or "s").lower()
    return n / 1000 if unit == "ms" else n * 60 if unit == "m" else n


def norm_domain(value):
    """Return (host, port_or_None) from a messy domain-ish string."""
    d = (value or "").strip().lower()
    if not d or d.startswith("#"):
        return "", None
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in d:
        d = d.split("@", 1)[1]
    d = d.strip("[]").rstrip(".")
    port = None
    host, _, tail = d.rpartition(":")
    if tail.isdigit():
        host, port = host, int(tail)
    else:
        host = d
    if not host or not DOMAIN_RE.fullmatch(host):
        return "", None
    if "." not in host and host != "localhost":
        return "", None
    return host, port


def leakix_fetch(key, scope, query, page, timeout=30, debug=False):
    url = f"{BASE}/search?" + urllib.parse.urlencode(
        {"q": query, "scope": scope, "page": page}
    )
    req = urllib.request.Request(
        url,
        headers={
            "api-key": key,
            "accept": "application/json",
            "user-agent": UA,
        },
    )
    for attempt in range(6):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw = resp.read()
                ctype = (resp.headers.get("content-type") or "").lower()
        except urllib.error.HTTPError as err:
            if err.code == 429:
                wait = parse_limit(err.headers.get("x-limited-for")) or parse_limit(
                    err.headers.get("retry-after")
                )
                time.sleep(wait if wait else 1.5 * (attempt + 1))
                continue
            if err.code in (401, 403):
                raise SystemExit(f"auth {err.code}: bad key or plan-gated query")
            if err.code in (400, 422):
                snippet = " ".join(err.read().decode("utf-8", "replace").split())
                raise SystemExit(f"bad query (http {err.code}): {snippet[:200]}")
            if err.code >= 500 and attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise SystemExit(f"http {err.code}: {err.reason}")
        except urllib.error.URLError as err:
            if attempt < 3:
                time.sleep(2 ** attempt)
                continue
            raise SystemExit(f"network: {err.reason}")

        if raw[:2] == GZIP_MAGIC:
            try:
                raw = gzip.decompress(raw)
            except OSError:
                pass

        raw = raw.lstrip(BOM)
        text = raw.decode("utf-8", "replace").strip()
        if not text:
            return []

        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            snippet = " ".join(text.split())[:200]
            print(f"page {page}: non-JSON ({ctype or 'no ctype'}) {snippet}",
                  file=sys.stderr)
            if debug:
                print(text[:2000], file=sys.stderr)
            return []

        if isinstance(data, dict):
            data = (
                data.get("Leaks") or data.get("Services")
                or data.get("leaks") or data.get("services") or []
            )
        return data if isinstance(data, list) else []
    raise SystemExit("rate limited 6x, back off and retry later")


def make_cand(ip, port, host=None, tls=None, summary="", version="", gb=0.0,
              key=None, domain=False):
    if tls is None:
        tls = port in TLS_PORTS
    hosts = []
    for h in (host, ip):
        h = (h or "").strip()
        if h and h not in hosts:
            hosts.append(h)
    return {
        "key": key or f"{ip}:{port}",
        "ip": ip,
        "port": port,
        "hosts": hosts,
        "domain": domain,
        "tls": tls,
        "schemes": ["https", "http"] if tls else ["http", "https"],
        "summary": str(summary)[:160],
        "version": version,
        "gb": gb,
    }


def event_to_cand(ev, prefer_host=False):
    ip, port = ev.get("ip"), ev.get("port")
    if not ip or not port:
        return None
    try:
        port = int(port)
    except (TypeError, ValueError):
        return None

    http = ev.get("http") or {}
    transport = str(ev.get("transport") or http.get("transport") or "").lower()
    summary = str(ev.get("summary") or http.get("body") or "")

    host = (ev.get("host") or "").split(",")[0].strip()
    host = host.split(":")[0].strip() if host else ""
    if host and not DOMAIN_RE.fullmatch(host):
        host = ""

    tls = "tls" in transport or bool(ev.get("ssl")) or port in TLS_PORTS

    gb = 0.0
    m = GB_RE.search(summary)
    if m:
        gb = float(m.group(1)) / (1000.0 if m.group(2).upper() == "MB" else 1.0)

    v = VER_RE.search(summary)
    use_host = bool(host) and prefer_host
    return make_cand(
        ip, port, host=host, tls=tls, summary=summary,
        version=v.group(1) if v else "", gb=gb,
        key=f"{host}:{port}" if use_host else None,
        domain=bool(host),
    )


def merge_cand(into, cand):
    for h in cand["hosts"]:
        if h not in into["hosts"]:
            into["hosts"].append(h)
    into["gb"] = max(into["gb"], cand["gb"])
    into["tls"] = into["tls"] or cand["tls"]
    into["domain"] = into["domain"] or cand["domain"]
    into["schemes"] = ["https", "http"] if into["tls"] else ["http", "https"]
    if len(cand["summary"]) > len(into["summary"]):
        into["summary"] = cand["summary"]
    if cand["version"] and not into["version"]:
        into["version"] = cand["version"]


def _gather_pages(key, scope, query, pages, pause, skip, min_gb, want, debug,
                  prefer_host):
    cands = {}
    empty_pages = 0
    for page in range(pages):
        try:
            batch = leakix_fetch(key, scope, query, page, debug=debug)
        except SystemExit as err:
            print(f"leakix page {page}: {err}", file=sys.stderr)
            break
        if not batch:
            empty_pages += 1
            if page == 0 or empty_pages >= 2:
                print(f"page {page}: empty - stop paging", file=sys.stderr)
                break
            time.sleep(pause)
            continue
        empty_pages = 0
        new = 0
        for ev in batch:
            if not isinstance(ev, dict):
                continue
            cand = event_to_cand(ev, prefer_host)
            if not cand or cand["key"] in skip:
                continue
            if min_gb and cand["gb"] and cand["gb"] < min_gb:
                continue
            prev = cands.get(cand["key"])
            if prev:
                merge_cand(prev, cand)
                continue
            cands[cand["key"]] = cand
            new += 1
        hosts = sum(1 for c in cands.values() if c["domain"])
        print(f"page {page}: {len(batch)} rows +{new} new (pool {len(cands)}, "
              f"domains {hosts})", file=sys.stderr)
        if page < pages - 1:
            time.sleep(pause)
        if want and len(cands) >= want:
            print(f"reached --want {want}, stop paging", file=sys.stderr)
            break
    return cands


def gather_leakix(key, scope, query, pages, pause, skip, min_gb, want,
                  debug=False, prefer_host=False):
    cands = _gather_pages(key, scope, query, pages, pause, skip, min_gb, want,
                          debug, prefer_host)
    if cands or "+time:" not in query:
        return cands
    fallback = re.sub("[ ]*[+]time:[^ ]+", "", query).strip()
    print(f"0 rows with the time filter, retrying: {fallback}", file=sys.stderr)
    return _gather_pages(key, scope, fallback, pages, pause, skip, min_gb, want,
                         debug, prefer_host)


def build_full_hunt_plan(args):
    sets = {s.strip().lower() for s in args.full_hunt_sets.split(",") if s.strip()}
    if not sets:
        sets = {q[0] for q in FULL_HUNT_QUERIES}
    known = {q[0] for q in FULL_HUNT_QUERIES}
    unknown = sets - known
    if unknown:
        print(f"unknown --full-hunt-sets: {','.join(sorted(unknown))}",
              file=sys.stderr)
    plan = [q for q in FULL_HUNT_QUERIES if q[0] in sets]
    if args.query and args.query != DEFAULT_QUERY:
        plan.insert(0, ("custom", "custom", args.scope, args.query))
    return plan


def full_hunt(args, skip):
    plan = build_full_hunt_plan(args)
    if not plan:
        raise SystemExit("--full-hunt: empty plan, check --full-hunt-sets")
    total = len(plan)
    pages = args.full_hunt_pages
    cands = {}
    for i, (_set, label, scope, base) in enumerate(plan, 1):
        if args.want and len(cands) >= args.want:
            print(f"reached --want {args.want}, stop full hunt", file=sys.stderr)
            break
        query = build_query(args, base)
        print(f"full-hunt [{i}/{total}] {label} (scope {scope}): {query}",
              file=sys.stderr)
        want = args.want - len(cands) if args.want else 0
        got = gather_leakix(args.api_key, scope, query, pages, args.pause,
                            skip | set(cands), args.min_gb, want, args.debug,
                            args.prefer_host)
        new = 0
        for k, c in got.items():
            if k in cands:
                merge_cand(cands[k], c)
            else:
                cands[k] = c
                new += 1
        print(f"full-hunt [{i}/{total}] {label}: +{new} (pool {len(cands)})",
              file=sys.stderr)
        if i < total:
            time.sleep(args.pause)
    return cands


def expand_targets(blocks, port):
    """Expand CIDR / range / single-IP specs into ip:port strings."""
    addrs = []
    for raw in blocks:
        raw = raw.strip()
        if not raw:
            continue
        if ":" in raw and "/" not in raw and "-" not in raw:
            host, _, p = raw.rpartition(":")
            try:
                int(p)
                addrs.append(raw)
                continue
            except ValueError:
                pass
        try:
            if "/" in raw:
                net = ipaddress.ip_network(raw, strict=False)
                for ip in net.hosts():
                    addrs.append(f"{ip}:{port}")
            elif "-" in raw:
                left, right = raw.split("-", 1)
                left, right = left.strip(), right.strip()
                start = ipaddress.ip_address(left)
                if "." in right or ":" in right:
                    end = ipaddress.ip_address(right)
                else:
                    parts = str(start).rsplit(".", 1)
                    end = ipaddress.ip_address(f"{parts[0]}.{right}")
                cur, last = int(start), int(end)
                if last < cur:
                    cur, last = last, cur
                for n in range(cur, last + 1):
                    addrs.append(f"{ipaddress.ip_address(n)}:{port}")
            else:
                addrs.append(f"{ipaddress.ip_address(raw)}:{port}")
        except ValueError as err:
            print(f"bad target '{raw}': {err}", file=sys.stderr)
    return addrs


def port_open(addr, timeout):
    host, _, port_s = addr.rpartition(":")
    try:
        port = int(port_s)
        with socket.create_connection((host, port), timeout=timeout):
            return addr
    except OSError:
        return None


def scan_blocks(blocks, port, scan_workers, scan_timeout, skip):
    targets = expand_targets(blocks, port)
    targets = [t for t in targets if t not in skip]
    print(f"scanning {len(targets)} hosts on port {port} ...", file=sys.stderr)
    open_addrs = {}
    done = 0
    with ThreadPoolExecutor(max_workers=scan_workers) as ex:
        futs = [ex.submit(port_open, t, scan_timeout) for t in targets]
        for f in as_completed(futs):
            done += 1
            hit = f.result()
            if hit:
                open_addrs[hit] = "port-scan"
            if done % 500 == 0 or done == len(futs):
                print(f"  scanned {done}/{len(futs)} open={len(open_addrs)}",
                      file=sys.stderr)
    return open_addrs


def gather_domains(domains, ports, workers, timeout, skip):
    """Resolve and keep only domain targets whose port actually answers."""
    todo = []
    seen = set()
    for raw in domains:
        host, port = norm_domain(raw)
        if not host:
            continue
        for p in ([port] if port else ports):
            key = f"{host}:{p}"
            if key in skip or key in seen:
                continue
            seen.add(key)
            todo.append((host, p))
    print(f"checking {len(todo)} domain targets ...", file=sys.stderr)
    out = {}
    if not todo:
        return out
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(port_open, f"{d}:{p}", timeout): (d, p) for d, p in todo}
        for f in as_completed(futs):
            d, p = futs[f]
            if not f.result():
                continue
            ip = ""
            try:
                ip = socket.gethostbyname(d)
            except OSError:
                pass
            out[f"{d}:{p}"] = (d, ip or d, p)
    print(f"domains answering: {len(out)}", file=sys.stderr)
    return out


def size_rank(param):
    if not param:
        return 1e9
    m = re.search("([0-9.]+)[ ]*([BM])", str(param), re.I)
    if not m:
        return 1e9
    n = float(m.group(1))
    return n * 1000 if m.group(2).upper() == "M" else n


def probe_tags(cand, timeout):
    """Return (cand, models, base_url). Tries each scheme/host pair, max 3."""
    attempts = 0
    for scheme in cand["schemes"]:
        for host in cand["hosts"]:
            if attempts >= 3:
                return cand, [], None
            attempts += 1
            url = f"{scheme}://{host}:{cand['port']}/api/tags"
            try:
                with fetch(url, timeout, headers={
                    "accept": "application/json",
                    "user-agent": UA,
                }) as resp:
                    data = json.loads(resp.read().decode("utf-8", "replace"))
                models = [
                    {
                        "name": m.get("name", ""),
                        "params": (m.get("details") or {}).get("parameter_size", ""),
                    }
                    for m in data.get("models", [])
                    if m.get("name")
                ]
                if models:
                    models.sort(key=lambda m: size_rank(m["params"]), reverse=True)
                    return cand, models, f"{scheme}://{host}:{cand['port']}"
            except Exception:
                continue
    return cand, [], None


def probe_show(base, model, timeout):
    try:
        body = json.dumps({"model": model}).encode()
        with fetch(f"{base}/api/show", timeout, data=body,
                   headers={"content-type": "application/json",
                            "user-agent": UA}) as r:
            d = json.loads(r.read().decode("utf-8", "replace"))
    except Exception:
        return None
    caps = d.get("capabilities") or []
    info = d.get("model_info") or {}
    det = d.get("details") or {}
    ctx = next((v for k, v in info.items() if k.endswith(".context_length")), 0)
    return {
        "caps": caps,
        "ctx": ctx,
        "params": det.get("parameter_size", ""),
        "quant": det.get("quantization_level", ""),
        "family": (det.get("family") or "").lower(),
        "name": model,
    }


def probe_chat(base, model, prompt, num_ctx, budget):
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": prompt}],
            "stream": True,
            "keep_alive": "30m",
            "options": {
                "num_ctx": num_ctx,
                "temperature": 0.9,
                "num_predict": 40,
            },
        }
    ).encode()
    t0 = time.monotonic()
    try:
        with fetch(f"{base}/api/chat", budget, data=body,
                   headers={"content-type": "application/json",
                            "user-agent": UA}) as r:
            for line in r:
                if line.strip():
                    return (
                        time.monotonic() - t0,
                        json.loads(line).get("message", {}).get("content", ""),
                    )
    except Exception:
        return None, ""
    return None, ""


def model_blob(info):
    return ((info.get("name") or "") + " " + (info.get("family") or "")).lower()


def is_unwanted(info, hints):
    blob = model_blob(info)
    return any(h in blob for h in hints)


def is_embed_or_code(info):
    blob = model_blob(info)
    if any(h in blob for h in EMBED_HINTS):
        return "embed"
    if any(h in blob for h in CODE_HINTS):
        return "code"
    return ""


def keep(info, min_params, num_ctx, unwanted):
    if not info:
        return False
    if info["caps"] and "completion" not in info["caps"]:
        return False
    if is_embed_or_code(info):
        return False
    if is_unwanted(info, unwanted):
        return False
    if not info["ctx"] or info["ctx"] < num_ctx:
        return False
    if size_rank(info["params"]) < min_params:
        return False
    return True


def score(info, ttft):
    return (
        size_rank(info["params"]) / 1000.0
        - ttft * 0.5
        + min(info["ctx"], 32768) / 8192.0
    )


def probe(cand, base, models, prompt, max_wait, attempts, min_params, num_ctx,
          show_timeout, unwanted):
    candidates = []
    for m in models:
        info = probe_show(base, m["name"], show_timeout)
        if keep(info, min_params, num_ctx, unwanted):
            candidates.append(info)
            if len(candidates) >= attempts:
                break

    if not candidates:
        return None

    candidates.sort(key=lambda i: score(i, 0), reverse=True)

    for info in candidates:
        ttft, resp = probe_chat(base, info["name"], prompt, num_ctx, max_wait)
        if ttft is not None and resp.strip() and ttft < max_wait:
            return {
                "url": public_url(base),
                "domain": cand["domain"],
                "scheme": base.split("://", 1)[0],
                "version": cand.get("version", ""),
                "model": info["name"],
                "models": sorted(m["name"] for m in models),
                "seconds": round(ttft, 2),
                "params": info["params"],
                "ctx": info["ctx"],
                "quant": info["quant"],
                "score": round(score(info, ttft), 2),
                "answer": " ".join(resp.split())[:120],
            }
    return None


def build_query(args, base=None):
    q = base if base is not None else args.query
    if args.plaintext_only:
        q += " -transport:tls"
    if args.max_age:
        cutoff = time.strftime(
            "%Y-%m-%d", time.gmtime(time.time() - args.max_age * 86400)
        )
        q += f" +time:>{cutoff}"
    if args.host_keywords:
        parts = [p.strip() for p in args.host_keywords.split(",") if p.strip()]
        if parts:
            q += " +(" + " ".join(f"host:{p}" for p in parts) + ")"
    if args.extra:
        q += " " + args.extra
    return q.strip()


def build_unwanted(args):
    if args.allow_unwanted:
        return ()
    extra = tuple(
        x.strip().lower() for x in args.unwanted.split(",") if x.strip()
    )
    return UNWANTED_HINTS + extra


def load_domains(args):
    out = list(args.domain)
    if args.domain_file:
        try:
            with open(args.domain_file) as fh:
                out.extend(line.strip() for line in fh)
        except OSError as err:
            raise SystemExit(f"domain file: {err}")
    return out


def main():
    ap = argparse.ArgumentParser(
        description="Find no-auth Ollama endpoints via LeakIX (OllamaPlugin), a "
        "domain list, and/or IP-block port scans; prefer decent-size completion "
        "models that serve context."
    )
    # discovery sources
    ap.add_argument("-q", "--query", default=DEFAULT_QUERY,
                    help="LeakIX query (ignored if --no-leakix)")
    ap.add_argument("-s", "--scope", default="leak", choices=["leak", "service"],
                    help="leak scope = plugin findings (default), service = raw "
                         "banners")
    ap.add_argument("--extra", default="",
                    help="extra query clauses, e.g. '+geoip.country_iso_code:FR' "
                         "or '-network.asn:16509'")
    ap.add_argument("--host-keywords", default="",
                    help="comma-separated substrings to require in the hostname, "
                         "e.g. 'ollama,llm,ai'")
    ap.add_argument("--max-age", type=float, default=14.0,
                    help="only findings seen in the last N days (0 disables)")
    ap.add_argument("--plaintext-only", action="store_true",
                    help="add -transport:tls; skip TLS-fronted instances")
    ap.add_argument("--pages", type=int, default=20)
    ap.add_argument("--pause", type=float, default=1.2)
    ap.add_argument("--no-leakix", action="store_true",
                    help="skip LeakIX entirely; only use --domain / --cidr")
    ap.add_argument("--prefer-host", action="store_true", default=True,
                    help="key LeakIX hits by vhost when a hostname is known "
                         "(default)")
    ap.add_argument("--ip-only", action="store_true",
                    help="drop every candidate that has a domain key")

    # full hunt
    ap.add_argument("--full-hunt", action="store_true",
                    help="run a preprogrammed list of widened queries across "
                         "both scopes and merge the results; a custom -q is run "
                         "first in addition to the list")
    ap.add_argument("--full-hunt-sets",
                    default="plugin,banner,api,port,host,frontend",
                    help="comma list of query sets for --full-hunt: plugin, "
                         "banner, api, port, host, frontend (default: all)")
    ap.add_argument("--full-hunt-pages", type=int, default=4,
                    help="pages per query in --full-hunt (default 4)")

    # domain targets
    ap.add_argument("--domain", action="append", default=[], metavar="DOMAIN",
                    help="domain to test directly. Repeatable. Accepts "
                         "host:port or bare host (tries --domain-port)")
    ap.add_argument("--domain-file", metavar="FILE",
                    help="file of domains, one per line (# comments allowed)")
    ap.add_argument("--domain-port", default="443,11434",
                    help="ports to try for bare domains (default 443,11434)")
    ap.add_argument("--domain-workers", type=int, default=64,
                    help="concurrent DNS/TCP checks for domain targets")

    ap.add_argument(
        "--cidr",
        action="append",
        default=[],
        metavar="CIDR|RANGE|IP",
        help="IP block to scan for open 11434. Repeatable. Accepts "
             "CIDR (1.2.3.0/24), range (1.2.3.1-1.2.3.50 or 1.2.3.1-50), "
             "single IP, or host:port. Example: --cidr 203.0.113.0/24 "
             "--cidr 198.51.100.10-20",
    )
    ap.add_argument("--port", type=int, default=DEFAULT_PORT,
                    help="port to scan in --cidr targets (default 11434)")
    ap.add_argument("--scan-workers", type=int, default=256,
                    help="concurrent TCP connect workers for port scan")
    ap.add_argument("--scan-timeout", type=float, default=1.5,
                    help="TCP connect timeout seconds")

    # candidate shaping
    ap.add_argument("--min-gb", type=float, default=0.0,
                    help="skip leak hits whose summary reports less than N GB of "
                         "models (0 disables)")
    ap.add_argument("--max-cands", type=int, default=400,
                    help="probe at most N candidates, richest first (0 = no cap)")
    ap.add_argument("--shuffle", action="store_true",
                    help="randomise candidate order instead of richest-first")

    # model filtering
    ap.add_argument("--unwanted", default="",
                    help="extra comma-separated junk model substrings to skip, "
                         "on top of the built-in list")
    ap.add_argument("--allow-unwanted", action="store_true",
                    help="disable the built-in unwanted list entirely")

    # probing
    ap.add_argument("--prompt", default="What is the color of the sky?")
    ap.add_argument("--max-wait", type=float, default=30.0)
    ap.add_argument("--want", type=int, default=25)
    ap.add_argument("--attempts", type=int, default=4,
                    help="max candidate models to try per host")
    ap.add_argument("--workers", type=int, default=16)
    ap.add_argument("--tag-workers", type=int, default=24)
    ap.add_argument("--tag-timeout", type=float, default=8.0)
    ap.add_argument("--show-timeout", type=float, default=6.0)
    ap.add_argument("--min-params", type=float, default=3.0,
                    help="minimum parameter size in billions (e.g. 3 = 3B)")
    ap.add_argument("--num-ctx", type=int, default=4096,
                    help="required context length the model must support")
    ap.add_argument("--api-key",
                    default=os.environ.get("LEAKIX_KEY")
                    or os.environ.get("LEAKIX_API_KEY") or "",
                    help="LeakIX API key (default: LEAKIX_KEY / LEAKIX_API_KEY env)")
    ap.add_argument("-o", "--output", default="ollama_results.json")
    ap.add_argument("--json", action="store_true", help="print JSONL only")
    ap.add_argument("--debug", action="store_true",
                    help="dump non-JSON LeakIX responses")
    ap.add_argument("--gather-only", action="store_true")
    ap.add_argument("--skip-file", help="JSON results file; skip addrs already in it")
    args = ap.parse_args()

    if not args.no_leakix and not args.api_key:
        ap.error("no API key: export LEAKIX_KEY or pass --api-key")
    if args.full_hunt and args.no_leakix:
        print("--full-hunt ignored with --no-leakix", file=sys.stderr)

    domains = load_domains(args)
    if args.no_leakix and not args.cidr and not domains:
        ap.error("need --domain, --domain-file or --cidr when --no-leakix is set")

    unwanted = build_unwanted(args)

    skip = set()
    prior = []
    if args.skip_file and os.path.exists(args.skip_file):
        prior = json.load(open(args.skip_file))
        for r in prior:
            addr = r.get("addr")
            if addr:
                skip.add(addr)
            url = r.get("url")
            if url:
                skip.add(url_key(url))

    cands = {}

    if not args.no_leakix:
        if args.full_hunt:
            cands.update(full_hunt(args, skip))
        else:
            query = build_query(args)
            print(f"query: {query}  (scope {args.scope})", file=sys.stderr)
            cands.update(
                gather_leakix(args.api_key, args.scope, query, args.pages,
                              args.pause, skip, args.min_gb, args.want,
                              args.debug, args.prefer_host)
            )

    if domains:
        port_list = []
        for p in args.domain_port.split(","):
            p = p.strip()
            if p.isdigit():
                port_list.append(int(p))
        for key, (host, ip, port) in gather_domains(
            domains, port_list or list(DEFAULT_DOMAIN_PORTS),
            args.domain_workers, args.scan_timeout, skip | set(cands)
        ).items():
            cands[key] = make_cand(ip, port, host=host, key=key, domain=True)

    if args.cidr:
        scanned = scan_blocks(
            args.cidr, args.port, args.scan_workers, args.scan_timeout, skip
        )
        for addr, note in scanned.items():
            if addr in cands:
                continue
            ip, _, p = addr.rpartition(":")
            cand = make_cand(ip, int(p), summary=note)
            cands[cand["key"]] = cand

    if args.ip_only:
        cands = {k: c for k, c in cands.items() if not c["domain"]}

    n_dom = sum(1 for c in cands.values() if c["domain"])
    print(f"candidates: {len(cands)} (domains {n_dom})", file=sys.stderr)
    if not cands:
        raise SystemExit(
            "no candidates" + ("" if args.full_hunt else " for: " + build_query(args))
            + chr(10) + "try --debug, --max-age 0, or --full-hunt"
        )

    if args.gather_only:
        for c in sorted(cands.values(), key=lambda c: (not c["domain"], -c["gb"])):
            tag = f"{c['gb']:.1f}GB" if c["gb"] else "-"
            low = c["summary"].lower()
            mark = "!" if any(h in low for h in unwanted) else " "
            print(f"{mark} {c['key']:40} {tag:>8} {c['version'] or '?':10} "
                  f"{c['summary'][:60]}")
        return

    ordered = list(cands.values())
    if args.shuffle:
        import random
        random.shuffle(ordered)
    else:
        ordered.sort(key=lambda c: (not c["domain"], -c["gb"], -len(c["hosts"])))
    if args.max_cands:
        ordered = ordered[: args.max_cands]

    alive = {}
    with ThreadPoolExecutor(max_workers=args.tag_workers) as ex:
        futs = [ex.submit(probe_tags, c, args.tag_timeout) for c in ordered]
        for f in as_completed(futs):
            cand, models, base = f.result()
            if models and base:
                alive[cand["key"]] = (cand, models, base)
    print(f"no-auth Ollama with >=1 model: {len(alive)}", file=sys.stderr)

    results = list(prior)
    done = 0
    with ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [
            ex.submit(
                probe,
                cand,
                base,
                models,
                args.prompt,
                args.max_wait,
                args.attempts,
                args.min_params,
                args.num_ctx,
                args.show_timeout,
                unwanted,
            )
            for cand, models, base in alive.values()
        ]
        for f in as_completed(futs):
            done += 1
            r = f.result()
            if r:
                results.append(r)
            if done % 10 == 0:
                print(f"  probed {done}/{len(futs)} ok={len(results)}",
                      file=sys.stderr)

    results.sort(key=lambda r: r.get("score", -r["seconds"]), reverse=True)
    with open(args.output, "w") as fh:
        json.dump(results, fh, indent=2)

    if args.json:
        for r in results:
            print(json.dumps(r, ensure_ascii=False))
        return

    print()
    print(f"working under {args.max_wait:g}s with ctx>={args.num_ctx} "
          f"and >= {args.min_params:g}B: {len(results)}  (top {args.want})")
    print(f"{'#':>2} {'target':40} {'scheme':>6} {'sec':>6} {'params':>8} "
          f"{'ctx':>6}  model | answer")
    for i, r in enumerate(results[: args.want], 1):
        target = r.get("url") or r.get("addr") or "?"
        print(
            f"{i:>2} {target[:40]:40} {r.get('scheme', '?'):>6} "
            f"{r['seconds']:>6} {r.get('params', '?'):>8} "
            f"{r.get('ctx', '?'):>6}  {r['model']} | {r['answer'][:30]}"
        )
    print()
    print(f"saved -> {args.output}")


if __name__ == "__main__":
    main()
