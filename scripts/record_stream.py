import base64
import datetime
import http.server
import json
import os
import queue
import re
import shutil
import signal
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import requests

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"


def b64url_to_hex(val: str) -> str:
    try:
        norm = val.strip().replace("-", "+").replace("_", "/")
        norm += "=" * ((4 - len(norm) % 4) % 4)
        return base64.b64decode(norm).hex().lower()
    except Exception:
        return ""


def extract_drm_keys(text: str) -> list[str]:
    if not text:
        return []
    pairs = []
    seen = set()

    def add_pair(kid: str, key: str):
        ck = re.sub(r"[-\s'\"]", "", kid or "").lower()
        cv = re.sub(r"[-\s'\"]", "", key or "").lower()
        if re.fullmatch(r"[a-f0-9]{32}", ck) and re.fullmatch(r"[a-f0-9]{32}", cv):
            p = f"{ck}:{cv}"
            if p not in seen:
                seen.add(p)
                pairs.append(p)

    for m in re.finditer(r"([a-f0-9]{8}-?[a-f0-9]{4}-?[a-f0-9]{4}-?[a-f0-9]{4}-?[a-f0-9]{12})\s*[:=]\s*([a-f0-9]{32})", text, re.I):
        add_pair(m.group(1), m.group(2))

    for m in re.finditer(r"clearKeys?\s*[:=]\s*\{([^}]+)\}", text, re.I):
        for kv in re.finditer(r"['\"]?([a-f0-9-]{32,36})['\"]?\s*:\s*['\"]([a-f0-9-]{32,36})['\"]", m.group(1), re.I):
            add_pair(kv.group(1), kv.group(2))

    for m in re.finditer(r'"k"\s*:\s*"([A-Za-z0-9+/_-]{16,}={0,2})"[^}]*"kid"\s*:\s*"([A-Za-z0-9+/_-]{16,}={0,2})"|"kid"\s*:\s*"([A-Za-z0-9+/_-]{16,}={0,2})"[^}]*"k"\s*:\s*"([A-Za-z0-9+/_-]{16,}={0,2})"', text, re.I):
        k_hex = b64url_to_hex(m.group(1) or m.group(4))
        kid_hex = b64url_to_hex(m.group(2) or m.group(3))
        add_pair(kid_hex, k_hex)

    # Separate keyId / kid and key / drmKey variables
    kid_m = re.search(r"(?:keyId|key_id|kid|drmKid)\s*[:=]\s*['\"]([a-f0-9-]{32,36})['\"]", text, re.I)
    key_m = re.search(r"(?:^|[,;\s{])(?:key|drmKey|drm_key|clearKey)\s*[:=]\s*['\"]([a-f0-9]{32})['\"]", text, re.I)
    if kid_m and key_m:
        add_pair(kid_m.group(1), key_m.group(1))

    return pairs


def unpack_html(html: str) -> str:
    extras = []
    for m in re.finditer(r"atob\(\s*['\"]([A-Za-z0-9+/=_-]{12,})['\"]\s*\)", html):
        try:
            norm = m.group(1).replace("-", "+").replace("_", "/")
            norm += "=" * ((4 - len(norm) % 4) % 4)
            dec = base64.b64decode(norm).decode("utf-8", errors="ignore")
            if dec:
                extras.append(dec)
        except Exception:
            pass
    return html + ("\n" + "\n".join(extras) if extras else "")


def resolve_json_channel_apis(url: str) -> tuple[str, list[str], str]:
    """Resolve cxwillow, cxfancode, ci365, sonucdn-v5, ohhocric, allrounder links via their JSON APIs."""
    try:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        cid = (qs.get("id") or qs.get("match") or qs.get("matchId") or qs.get("ch") or qs.get("channel") or [""])[0].strip()
        if not cid and parsed.query and "=" not in parsed.query:
            cid = parsed.query.strip()
        if not cid:
            return "", [], ""

        # 0. Check cxwillow.pages.dev/primary (?match=B0HW8WDJ7W)
        if "cxwillow" in url.lower() or "willow" in url.lower():
            try:
                r = requests.get("https://cxwillow.pages.dev/primary", headers={"User-Agent": UA}, timeout=10)
                if r.ok:
                    data = r.json()
                    for it in (data.get("Matches") or []):
                        if str(it.get("match_id") or "").strip().lower() == cid.lower():
                            alpha = it.get("stream_url_alpha") or {}
                            bravo = it.get("stream_url_bravo") or {}
                            s_url = ""
                            for srv_dict in (alpha, bravo):
                                if isinstance(srv_dict, dict):
                                    for v in srv_dict.values():
                                        if isinstance(v, str) and v.startswith("http"):
                                            s_url = v.strip()
                                            break
                                if s_url:
                                    break
                            keys = extract_drm_keys(str(it.get("drm_key") or ""))
                            if s_url:
                                print(f"Resolved via cxwillow/primary ({cid}): {len(keys)} DRM keys")
                                return s_url, keys, ""
            except Exception as e:
                print(f"cxwillow lookup warning: {e}")

        # 0b. Check cxfancode.vercel.app/api/feed-streams (?match=4250960)
        if "cxfancode" in url.lower() or "fancode" in url.lower():
            try:
                r = requests.get("https://cxfancode.vercel.app/api/feed-streams", headers={"User-Agent": UA}, timeout=10)
                if r.ok:
                    data = r.json()
                    for m in (data.get("matches") or []):
                        if str(m.get("match_id") or m.get("id") or "").strip() == cid:
                            s_url = (m.get("masterUrl") or m.get("adfree_url") or m.get("dai_url") or "").strip()
                            if not s_url and isinstance(m.get("qualities"), dict):
                                for qk in ("1080p", "720p", "480p"):
                                    if m["qualities"].get(qk):
                                        s_url = m["qualities"][qk].strip()
                                        break
                            if s_url:
                                print(f"Resolved via cxfancode/feed-streams ({cid})")
                                return s_url, [], ""
            except Exception as e:
                print(f"cxfancode lookup warning: {e}")

        # 1. Check sonujson-v7/Data/sports.json & sportlink-tv11.pages.dev/sports.json
        if any(d in url.lower() for d in ("ci365", "sonucdn", "sonujson", "sportlink", "star", "jio")):
            for sports_api in ("https://sonujson-v7.pages.dev/Data/sports.json", "https://sportlink-tv11.pages.dev/sports.json"):
                try:
                    r = requests.get(sports_api, headers={"User-Agent": UA}, timeout=10)
                    if r.ok:
                        data = r.json()
                        items = data if isinstance(data, list) else (data.get("channels") or data.get("streams") or data.get("data") or [])
                        for it in items:
                            it_id = str(it.get("id") or it.get("channel_id") or "").strip()
                            if it_id.lower() == cid.lower():
                                s_url = (it.get("stream_url") or it.get("url") or "").strip()
                                cookie = (it.get("cookie") or "").strip()
                                keys = []
                                for arr_key in ("sonuxs", "sportlink", "keys"):
                                    if isinstance(it.get(arr_key), list):
                                        for k in it[arr_key]:
                                            keys.extend(extract_drm_keys(str(k)))
                                if it.get("key_id") and it.get("key"):
                                    keys.extend(extract_drm_keys(f"{it['key_id']}:{it['key']}"))
                                if it.get("drm_key"):
                                    keys.extend(extract_drm_keys(str(it["drm_key"])))
                                if s_url:
                                    print(f"Resolved via sports.json ({it_id}): {len(keys)} DRM keys, cookie={bool(cookie)}")
                                    return s_url, list(dict.fromkeys(keys)), cookie
                except Exception as e:
                    print(f"sports.json lookup warning: {e}")

        # 2. Check loura.json / allrounder id.json / fancode.json
        for api_url in ("https://sonujson-v7.pages.dev/loura.json", "https://allrounder2-0.pages.dev/id.json"):
            try:
                r = requests.get(api_url, headers={"User-Agent": UA}, timeout=8)
                if r.ok:
                    data = r.json()
                    for it in (data.get("iframes") or []):
                        if str(it.get("id") or "").strip().lower() == cid.lower() and it.get("iframeSrc"):
                            return it["iframeSrc"].strip(), [], ""
            except Exception:
                pass

        if "fancode" in url.lower() or "ci365" in url.lower():
            try:
                r = requests.get("https://raw.githubusercontent.com/kajju027/Fancode-Events-Json/refs/heads/main/fancode.json", headers={"User-Agent": UA}, timeout=8)
                if r.ok:
                    data = r.json()
                    for m in (data.get("matches") or []):
                        if str(m.get("match_id") or "") == cid or str(m.get("id") or "") == cid:
                            s = m.get("adfree_url") or m.get("dai_url") or m.get("stream_url") or ""
                            if s:
                                return s.strip(), [], ""
            except Exception:
                pass
    except Exception:
        pass
    return "", [], ""


def resolve_via_playwright(target_url: str) -> tuple[str, list[str], str, str]:
    """Use headless Chromium to execute JS embeds (e.g. ehgembxe.cfd) and sniff live .m3u8/.mpd + headers."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Playwright not installed, skipping browser sniff.")
        return "", [], "", ""

    print(f"Launching Playwright Chromium to resolve JS stream for: {target_url}")
    found_media = []
    found_keys = []
    found_referer = target_url
    found_cookie = ""

    try:
        use_headless = not bool(os.environ.get("DISPLAY"))
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=use_headless,
                args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-blink-features=AutomationControlled"]
            )
            context = browser.new_context(
                user_agent=UA,
                viewport={"width": 1280, "height": 720},
                ignore_https_errors=True
            )
            context.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined});")
            page = context.new_page()
            page.route("**/disable-devtool*", lambda route: route.abort())

            def on_request(req):
                u = req.url
                if re.search(r"\.(m3u8|mpd)(\?|$|#)", u, re.I) or ("/tflix/" in u and ".m3u8" in u):
                    if u not in found_media:
                        found_media.append(u)
                    hdrs = req.headers or {}
                    nonlocal found_referer, found_cookie
                    if hdrs.get("referer"):
                        found_referer = hdrs["referer"]
                    if hdrs.get("cookie"):
                        found_cookie = hdrs["cookie"]

            def on_response(resp):
                try:
                    u = resp.url
                    ct = (resp.headers.get("content-type") or "").lower()
                    if any(x in ct for x in ("mpegurl", "dash+xml", "vnd.apple")):
                        if u not in found_media:
                            found_media.append(u)
                        req_hdrs = resp.request.headers or {}
                        nonlocal found_referer, found_cookie
                        if req_hdrs.get("referer"):
                            found_referer = req_hdrs["referer"]
                        if req_hdrs.get("cookie"):
                            found_cookie = req_hdrs["cookie"]
                        return
                    if any(t in ct for t in ("json", "javascript", "text", "octet-stream")) or ".json" in u:
                        if resp.status == 200:
                            body = resp.text()
                            if body and len(body) < 250000:
                                stripped = body.lstrip()
                                if stripped.startswith("#EXTM3U") or "<MPD" in stripped[:300]:
                                    if u not in found_media:
                                        found_media.append(u)
                                    req_hdrs = resp.request.headers or {}
                                    if req_hdrs.get("referer"):
                                        found_referer = req_hdrs["referer"]
                                    if req_hdrs.get("cookie"):
                                        found_cookie = req_hdrs["cookie"]
                                found_keys.extend(extract_drm_keys(body))
                                for m in re.findall(r"https?://[^\s'\"<>\\]+\.(?:mpd|m3u8)(?:[^\s'\"<>\\]*)?", body, re.I):
                                    clean_m = m.replace("\\/", "/")
                                    if clean_m not in found_media:
                                        found_media.append(clean_m)
                except Exception:
                    pass

            page.on("request", on_request)
            page.on("response", on_response)

            try:
                page.goto(target_url, wait_until="domcontentloaded", timeout=25000)
            except Exception:
                pass

            # Wait up to 10 seconds first for auto-redirect + auto-play WASM/JS players
            for _ in range(20):
                if found_media:
                    break
                page.wait_for_timeout(500)

            # Click play button only if manifest still not requested
            if not found_media:
                for sel in ("#centerPlay", "#playBtn", ".play-button", "button[aria-label*='Play' i]", "video"):
                    try:
                        el = page.query_selector(sel)
                        if el:
                            el.click(timeout=1000)
                            break
                    except Exception:
                        pass
                for _ in range(24):
                    if found_media:
                        break
                    page.wait_for_timeout(500)

            if not found_media:
                print(f"Playwright did not capture manifest. Final URL: {page.url}")

            # Grab DOM video/source/iframe if still empty
            if not found_media:
                try:
                    html = page.content()
                    found_keys.extend(extract_drm_keys(html))
                    for m in re.findall(r"https?://[^\s'\"<>\\]+\.(?:mpd|m3u8)(?:[^\s'\"<>\\]*)?", html, re.I):
                        if m not in found_media:
                            found_media.append(m)
                except Exception:
                    pass

            if not found_cookie:
                try:
                    cookies = context.cookies()
                    if cookies:
                        found_cookie = "; ".join(f"{c['name']}={c['value']}" for c in cookies)
                except Exception:
                    pass

            browser.close()
    except Exception as e:
        print(f"Playwright resolution warning: {e}")

    best_url = found_media[0] if found_media else ""
    if best_url:
        print(f"Playwright captured stream! ({len(found_keys)} DRM keys)")
    return best_url, list(dict.fromkeys(found_keys)), found_referer, found_cookie


_CUSTOM_UA = None


def get_effective_ua() -> str:
    return _CUSTOM_UA or UA


def unwrap_stream_and_keys(raw_url: str, raw_key: str) -> tuple[str, list[str], str, str]:
    global _CUSTOM_UA
    url = raw_url.strip()
    referer = ""
    cookie = ""
    keys = extract_drm_keys(raw_key)

    # Unwrap NS Player / IPTV pipe format: URL|Cookie=...&User-Agent=...&Referer=...&Origin=...&drmLicense=kid:key,...
    if "|" in url:
        base_u, pipe_part = url.split("|", 1)
        url = base_u.strip()
        for pair in pipe_part.split("&"):
            if "=" not in pair:
                continue
            pk, pv = pair.split("=", 1)
            pk_low = pk.strip().lower()
            pv_val = urllib.parse.unquote(pv.strip())
            if pk_low == "cookie" and pv_val:
                cookie = pv_val
            elif pk_low == "referer" and pv_val:
                referer = pv_val
            elif pk_low == "origin" and pv_val and not referer:
                referer = pv_val
            elif pk_low == "user-agent" and pv_val:
                _CUSTOM_UA = pv_val
            elif pk_low in ("drmlicense", "drm", "key", "keys", "clearkey") and pv_val:
                keys.extend(extract_drm_keys(pv_val))

    # Unwrap #clearkey= or ?stream= / ?url= / ?key=
    if "#clearkey=" in url.lower():
        parts = re.split(r"#clearkey=", url, flags=re.I)
        url = parts[0]
        keys.extend(extract_drm_keys(parts[1]))

    try:
        parsed = urllib.parse.urlparse(url)
        qs = urllib.parse.parse_qs(parsed.query)
        for k_param in ("key", "keys", "drm", "clearkey", "drmLicense"):
            if k_param in qs:
                for val in qs[k_param]:
                    keys.extend(extract_drm_keys(val))
        for s_param in ("stream", "url", "src"):
            if s_param in qs and qs[s_param]:
                candidate = qs[s_param][0]
                if candidate.startswith("http"):
                    url = candidate
                    break
    except Exception:
        pass

    # Step 1: Try JSON channel APIs (ci365, sonucdn-v5, ohhocric, allrounder)
    if not re.search(r"\.(m3u8|mpd|mp4|ts)(\?|$|#)", url, re.I):
        api_url, api_keys, api_cookie = resolve_json_channel_apis(url)
        if api_url:
            url = api_url
            keys.extend(api_keys)
            if api_cookie:
                cookie = api_cookie

    # Step 2: Static HTML + 1-hop iframe extraction (fast path for kpores.ru etc.)
    if not re.search(r"\.(m3u8|mpd|mp4|ts)(\?|$|#)", url, re.I):
        try:
            resp = requests.get(url, headers={"User-Agent": UA}, timeout=15)
            if resp.ok and resp.text:
                body = unpack_html(resp.text)
                keys.extend(extract_drm_keys(body))
                media = re.findall(r"https?://[^\s'\"<>\\]+\.(?:mpd|m3u8)(?:[^\s'\"<>\\]*)?", body, re.I)
                if media:
                    referer = url
                    url = media[0].replace("\\/", "/")
                else:
                    iframes = re.findall(r"<iframe[^>]+src=[\"']([^\"']+)[\"']", body, re.I)
                    for ifr in iframes[:3]:
                        if ifr.startswith("//"):
                            ifr = "https:" + ifr
                        elif ifr.startswith("/"):
                            ifr = urllib.parse.urljoin(url, ifr)
                        if ifr.startswith("http"):
                            r2 = requests.get(ifr, headers={"User-Agent": UA, "Referer": url}, timeout=12)
                            if r2.ok and r2.text:
                                b2 = unpack_html(r2.text)
                                keys.extend(extract_drm_keys(b2))
                                m2 = re.findall(r"https?://[^\s'\"<>\\]+\.(?:mpd|m3u8)(?:[^\s'\"<>\\]*)?", b2, re.I)
                                if m2:
                                    referer = ifr
                                    url = m2[0].replace("\\/", "/")
                                    break
        except Exception as e:
            print(f"Page extraction warning: {e}")

    # Step 3: Playwright Chromium fallback for JS-loaded players (e.g. ehgembxe.cfd/imifneoj-1129)
    if not re.search(r"\.(m3u8|mpd|mp4|ts)(\?|$|#)", url, re.I):
        pw_url, pw_keys, pw_ref, pw_cookie = resolve_via_playwright(url)
        if pw_url:
            url = pw_url
            keys.extend(pw_keys)
            if pw_ref:
                referer = pw_ref
            if pw_cookie:
                cookie = pw_cookie

    # Auto-proxy FanCode URLs through cxfancode.vercel.app/api/hls-proxy + local segment rewriter if direct access is blocked
    if "fancode.com" in url.lower() and "cxfancode.vercel.app" not in url.lower() and "127.0.0.1" not in url:
        try:
            chk = requests.get(url, headers={"User-Agent": UA}, timeout=8)
            if not chk.ok:
                print(f"Direct FanCode returned HTTP {chk.status_code}, routing via cxfancode hls-proxy + segment rewriter...")
                url = ensure_fancode_rewriter_url(url)
                referer = ""
        except Exception:
            url = ensure_fancode_rewriter_url(url)
            referer = ""

    dedup_keys = list(dict.fromkeys(keys))
    return url, dedup_keys, referer, cookie


_LOCAL_HLS_PROXY_PORT = None


def start_local_hls_proxy_rewriter(proxy_prefix: str = "https://cxfancode.vercel.app/api/hls-proxy?url=") -> int:
    """Start a lightweight localhost HTTP server that rewrites FanCode .m3u8 segment URLs through hls-proxy."""
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass

        def do_GET(self):
            try:
                parsed = urllib.parse.urlparse(self.path)
                qs = urllib.parse.parse_qs(parsed.query)
                target = (qs.get("url") or [""])[0]
                if not target:
                    self.send_error(400)
                    return
                r = requests.get(proxy_prefix + urllib.parse.quote(target, safe=""), headers={"User-Agent": UA}, timeout=15)
                if not r.ok:
                    self.send_error(r.status_code)
                    return
                port = self.server.server_address[1]
                out_lines = []
                for line in r.text.splitlines():
                    s = line.strip()
                    if not s:
                        out_lines.append(line)
                    elif s.startswith("#"):
                        def repl_uri(m):
                            u = urllib.parse.urljoin(target, m.group(1))
                            return f'URI="{proxy_prefix}{urllib.parse.quote(u, safe="")}"'
                        out_lines.append(re.sub(r'URI="([^"]+)"', repl_uri, line))
                    else:
                        if "hls-proxy?url=" in s:
                            inner_qs = urllib.parse.parse_qs(urllib.parse.urlparse(s).query)
                            abs_u = (inner_qs.get("url") or [s])[0]
                        else:
                            abs_u = urllib.parse.urljoin(target, s)
                        if ".m3u8" in abs_u.lower():
                            out_lines.append(f"http://127.0.0.1:{port}/hls?url={urllib.parse.quote(abs_u, safe='')}")
                        else:
                            out_lines.append(f"{proxy_prefix}{urllib.parse.quote(abs_u, safe='')}")
                body = "\n".join(out_lines).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/vnd.apple.mpegurl")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except Exception:
                self.send_error(502)

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    srv.daemon_threads = True
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return port


def ensure_fancode_rewriter_url(raw_fancode_url: str) -> str:
    global _LOCAL_HLS_PROXY_PORT
    if _LOCAL_HLS_PROXY_PORT is None:
        _LOCAL_HLS_PROXY_PORT = start_local_hls_proxy_rewriter()
    return f"http://127.0.0.1:{_LOCAL_HLS_PROXY_PORT}/hls?url={urllib.parse.quote(raw_fancode_url, safe='')}"


def sanitize_filename(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "Live_Match").strip()).strip("_")
    return clean[:80] or "Live_Match"


def format_hms(total_seconds: int) -> str:
    h = total_seconds // 3600
    m = (total_seconds % 3600) // 60
    s = total_seconds % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def _dir_bytes(path: str) -> int:
    total = 0
    try:
        for root, _, files in os.walk(path):
            for f in files:
                try:
                    total += os.path.getsize(os.path.join(root, f))
                except Exception:
                    pass
    except Exception:
        pass
    return total


def run_with_wall_timeout(cmd: list[str], wall_limit_sec: int, watch_dir: str = "", stall_limit_sec: int = 50, stop_event: threading.Event | None = None) -> int:
    """Run subprocess with hard wall-clock limit AND stall watchdog (kills if 0 new bytes for stall_limit_sec)."""
    proc = subprocess.Popen(cmd)
    start_ts = time.time()
    last_bytes = _dir_bytes(watch_dir) if watch_dir else 0
    last_progress_ts = start_ts

    while True:
        rc = proc.poll()
        if rc is not None:
            return rc

        if stop_event is not None and stop_event.is_set():
            break

        now = time.time()
        if (now - start_ts) >= wall_limit_sec:
            print(f"Wall-clock limit ({wall_limit_sec}s) reached, stopping recorder gracefully...")
            break

        if watch_dir:
            cur_bytes = _dir_bytes(watch_dir)
            if cur_bytes > last_bytes:
                last_bytes = cur_bytes
                last_progress_ts = now
            elif (now - last_progress_ts) >= stall_limit_sec and (now - start_ts) >= stall_limit_sec:
                print(f"Stream stalled (no new data for {stall_limit_sec}s), restarting recorder...")
                break

        time.sleep(5)

    try:
        proc.send_signal(signal.SIGINT)
        return proc.wait(timeout=15)
    except Exception:
        proc.kill()
        return proc.wait()


def run_n_m3u8dl(url: str, keys: list[str], out_dir: str, save_name: str, duration_sec: int, referer: str = "", cookie: str = "") -> int:
    re_bin = shutil.which("N_m3u8DL-RE")
    if not re_bin:
        print("N_m3u8DL-RE not found in PATH")
        return 127
    base_cmd = [
        re_bin,
        url,
        "--save-dir", out_dir,
        "--save-name", save_name,
        "--auto-select",
        "-sv", "for=best",
        "-sa", "for=best",
        "--live-take-count", "3",
        "--live-real-time-merge",
        "--live-record-limit", format_hms(duration_sec),
        "-M", "format=mp4",
        "--no-log",
        "-H", f"User-Agent: {get_effective_ua()}",
    ]
    if keys:
        # Prefer Bento4 mp4decrypt when installed (fixes black-screen CENC video); fallback to FFMPEG
        if shutil.which("mp4decrypt"):
            base_cmd.extend(["--decryption-engine", "MP4DECRYPT"])
        else:
            base_cmd.extend(["--decryption-engine", "FFMPEG"])
    if referer:
        p = urllib.parse.urlparse(referer)
        origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
        base_cmd.extend(["-H", f"Referer: {referer}"])
        if origin:
            base_cmd.extend(["-H", f"Origin: {origin}"])
    if cookie:
        base_cmd.extend(["-H", f"Cookie: {cookie}"])
    for k in keys:
        base_cmd.extend(["--key", k])

    wall_limit = duration_sec + 45
    t_start = time.time()
    print("Starting N_m3u8DL-RE recording (live-pipe-mux)...")
    rc = run_with_wall_timeout(base_cmd + ["--live-pipe-mux"], wall_limit, watch_dir=out_dir)
    if rc != 0:
        has_file = any(f.endswith((".mp4", ".ts", ".mkv")) and os.path.getsize(os.path.join(out_dir, f)) > 10240 for f in os.listdir(out_dir))
        rem_budget = int(wall_limit - (time.time() - t_start))
        if not has_file and rem_budget >= 20:
            print(f"N_m3u8DL-RE pipe-mux exited {rc}, retrying standard live merge ({rem_budget}s left)...")
            rc = run_with_wall_timeout(base_cmd, rem_budget, watch_dir=out_dir)
    return rc


def pick_best_hls_variant(url: str, referer: str = "", cookie: str = "") -> tuple[str, bool]:
    """Return (best_url, needs_n_m3u8dl) so highest quality is always recorded."""
    try:
        hdrs = {"User-Agent": UA}
        if referer:
            p = urllib.parse.urlparse(referer)
            hdrs["Referer"] = referer
            if p.scheme and p.netloc:
                hdrs["Origin"] = f"{p.scheme}://{p.netloc}"
        if cookie:
            hdrs["Cookie"] = cookie
        r = requests.get(url, headers=hdrs, timeout=10)
        if not r.ok or "#EXT-X-STREAM-INF" not in r.text:
            return url, False
        # Separate audio renditions: let N_m3u8DL-RE --auto-select pick best 1080p video + audio
        if "#EXT-X-MEDIA:TYPE=AUDIO" in r.text:
            print("Multi-track HLS audio detected, using N_m3u8DL-RE --auto-select for best quality")
            return url, True
        lines = [ln.strip() for ln in r.text.splitlines() if ln.strip()]
        best_bw = -1
        best_url = url
        for i, ln in enumerate(lines):
            if ln.startswith("#EXT-X-STREAM-INF:") and i + 1 < len(lines) and not lines[i + 1].startswith("#"):
                bw_m = re.search(r"BANDWIDTH=(\d+)", ln)
                bw = int(bw_m.group(1)) if bw_m else 0
                if bw > best_bw:
                    best_bw = bw
                    best_url = urllib.parse.urljoin(url, lines[i + 1])
        if best_url != url:
            print(f"Selected highest HLS quality (bandwidth={best_bw})")
        return best_url, False
    except Exception:
        return url, False


def run_ffmpeg(url: str, out_path: str, duration_sec: int, referer: str = "", cookie: str = "") -> int:
    url, _ = pick_best_hls_variant(url, referer, cookie)
    hdr_lines = []
    if referer:
        p = urllib.parse.urlparse(referer)
        origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
        hdr_lines.append(f"Referer: {referer}")
        if origin:
            hdr_lines.append(f"Origin: {origin}")
    if cookie:
        hdr_lines.append(f"Cookie: {cookie}")
    cmd = [
        "ffmpeg", "-y",
        "-user_agent", get_effective_ua(),
    ]
    if hdr_lines:
        cmd.extend(["-headers", "\r\n".join(hdr_lines) + "\r\n"])
    cmd.extend([
        "-reconnect", "1",
        "-reconnect_streamed", "1",
        "-reconnect_delay_max", "5",
        "-rw_timeout", "15000000",
        "-i", url,
        "-t", str(duration_sec),
        "-c", "copy",
        "-movflags", "+faststart",
        out_path,
    ])
    print("Starting ffmpeg recording...")
    return run_with_wall_timeout(cmd, duration_sec + 35, watch_dir=os.path.dirname(out_path))


def remux_dir_to_mp4(target_dir: str) -> list[str]:
    """Remux any .ts/.mkv/.webm files under target_dir into clean .mp4 and return list of .mp4 paths."""
    for root, _, files in os.walk(target_dir):
        for fname in sorted(files):
            if fname.endswith((".ts", ".mkv", ".webm")):
                src_path = os.path.join(root, fname)
                if os.path.getsize(src_path) > 10240:
                    mp4_target = os.path.join(target_dir, os.path.splitext(fname)[0] + ".mp4")
                    print(f"Remuxing {fname} -> {os.path.basename(mp4_target)} ...")
                    if fname.endswith(".webm"):
                        attempts = [
                            ["ffmpeg", "-y", "-fflags", "+genpts", "-i", src_path, "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", mp4_target],
                            ["ffmpeg", "-y", "-fflags", "+genpts", "-i", src_path, "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", mp4_target],
                        ]
                    else:
                        attempts = [
                            ["ffmpeg", "-y", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", src_path, "-c", "copy", "-movflags", "+faststart", mp4_target],
                            ["ffmpeg", "-y", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", src_path, "-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart", mp4_target],
                            ["ffmpeg", "-y", "-fflags", "+genpts", "-err_detect", "ignore_err", "-i", src_path, "-c:v", "copy", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", mp4_target],
                            ["ffmpeg", "-y", "-fflags", "+genpts+discardcorrupt", "-err_detect", "ignore_err", "-i", src_path, "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", mp4_target],
                        ]
                    for cmd_remux in attempts:
                        remux = subprocess.run(cmd_remux)
                        if remux.returncode == 0 and os.path.exists(mp4_target) and os.path.getsize(mp4_target) > 10240:
                            os.remove(src_path)
                            break

    mp4s = []
    for root, _, files in os.walk(target_dir):
        for f in sorted(files):
            p = os.path.join(root, f)
            if f.endswith(".mp4") and os.path.getsize(p) > 10240:
                mp4s.append(p)
    return mp4s


def upload_to_gdrive_now(file_path: str) -> bool:
    """Upload a finished MP4 file to Google Drive via rclone and delete local copy on success."""
    conf_data = os.environ.get("RCLONE_CONF_DATA", "").strip()
    if not conf_data or not shutil.which("rclone") or not os.path.exists(file_path):
        return False

    folder_name = os.environ.get("GDRIVE_FOLDER", "CricfreexRecordings").strip() or "CricfreexRecordings"
    remote_name = os.environ.get("GDRIVE_REMOTE", "").strip()
    if not remote_name:
        m = re.search(r"^\[([^\]]+)\]", conf_data, re.M)
        remote_name = m.group(1).strip() if m else "gdrive"

    tmp_conf = None
    try:
        fd, tmp_conf = tempfile.mkstemp(prefix="rc_", suffix=".conf")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(conf_data + "\n")
        dest = f"{remote_name}:{folder_name}/"
        print(f"[Live Upload] Uploading {os.path.basename(file_path)} -> {dest} ...")
        res = subprocess.run([
            "rclone", "copy", file_path, dest,
            "--config", tmp_conf,
            "--drive-chunk-size", "64M",
            "--transfers", "2",
            "--tpslimit", "4",
            "--retries", "8",
            "--low-level-retries", "15",
            "--retries-sleep", "5s",
            "--stats", "20s",
            "-v",
        ])
        if res.returncode == 0:
            print(f"[Live Upload] Uploaded {os.path.basename(file_path)} successfully!")
            try:
                os.remove(file_path)
            except Exception:
                pass
            return True
        print(f"[Live Upload] rclone exited {res.returncode} for {os.path.basename(file_path)}")
        return False
    except Exception as e:
        print(f"[Live Upload] Warning: {e}")
        return False
    finally:
        if tmp_conf and os.path.exists(tmp_conf):
            try:
                os.remove(tmp_conf)
            except Exception:
                pass


def trigger_next_chain_job(raw_url: str, raw_key: str, title: str, remaining_min: int, chunk_min: int, next_part: int):
    """Trigger the next 5-hour GitHub Actions job automatically for 12h/24h continuous recording."""
    pat = os.environ.get("GH_RECORD_PAT", "").strip()
    repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    if not pat or not repo:
        print(f"Auto-chain skipped ({remaining_min} min left): add GH_RECORD_PAT secret to auto-continue past 5h.")
        return
    try:
        api = f"https://api.github.com/repos/{repo}/actions/workflows/record.yml/dispatches"
        payload = {
            "ref": "main",
            "inputs": {
                "stream_url": raw_url,
                "drm_key": raw_key,
                "title": title,
                "duration_minutes": str(remaining_min),
                "chunk_minutes": str(chunk_min),
                "gdrive_folder": os.environ.get("GDRIVE_FOLDER", "CricfreexRecordings"),
                "gdrive_remote": os.environ.get("GDRIVE_REMOTE", ""),
                "part_offset": str(next_part),
            },
        }
        r = requests.post(
            api,
            headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {pat}"},
            json=payload,
            timeout=15,
        )
        if r.status_code in (201, 204):
            print(f"Auto-chained next job! Remaining: {remaining_min} min (starting at Part {next_part})")
        else:
            print(f"Auto-chain dispatch failed ({r.status_code}): {r.text[:200]}")
    except Exception as e:
        print(f"Auto-chain error: {e}")


def record_via_browser_capture(target_url: str, out_webm: str, duration_sec: int) -> int:
    """Record WASM/DRM-scrambled players (ehgembxe, rigiy, trendy*) directly from Chromium <video>.captureStream()."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return 127

    print(f"Starting Browser MediaRecorder capture ({duration_sec}s) for: {target_url}")
    use_headless = not bool(os.environ.get("DISPLAY"))
    bytes_written = 0

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=use_headless,
                args=[
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    "--disable-blink-features=AutomationControlled",
                    "--autoplay-policy=no-user-gesture-required",
                ],
            )
            context = browser.new_context(
                user_agent=UA,
                viewport={"width": 1920, "height": 1080},
                ignore_https_errors=True,
            )
            context.add_init_script("Object.defineProperty(navigator, 'webdriver', {get: () => undefined});")
            page = context.new_page()
            page.route("**/disable-devtool*", lambda route: route.abort())

            with open(out_webm, "wb") as fh:
                def on_chunk(b64_data: str):
                    nonlocal bytes_written
                    try:
                        raw = base64.b64decode(b64_data)
                        fh.write(raw)
                        fh.flush()
                        bytes_written += len(raw)
                    except Exception:
                        pass

                page.expose_function("pyWriteChunk", on_chunk)
                try:
                    page.goto(target_url, wait_until="domcontentloaded", timeout=25000)
                except Exception:
                    pass

                # Find the frame (main or nested iframe) that has a playing <video>
                target_frame = None
                for _ in range(45):
                    for fr in page.frames:
                        try:
                            ready = fr.evaluate("""() => {
                                const v = document.querySelector('video');
                                if (!v) return false;
                                v.muted = false;
                                v.play().catch(() => {});
                                return v.readyState >= 2 && v.videoWidth > 0;
                            }""")
                            if ready:
                                target_frame = fr
                                break
                        except Exception:
                            pass
                    if target_frame:
                        break
                    page.wait_for_timeout(500)

                if not target_frame:
                    print("Browser capture: no active <video> element found.")
                    browser.close()
                    return 1

                # Wait up to 10s for player ABR to ramp up to HD (720p/1080p) before recording
                for _ in range(20):
                    try:
                        vh = target_frame.evaluate("() => { const v = document.querySelector('video'); return v ? (v.videoHeight || 0) : 0; }")
                        if vh >= 720:
                            print(f"Browser capture: HD ready ({vh}p)")
                            break
                    except Exception:
                        pass
                    page.wait_for_timeout(500)

                # Attach MediaRecorder to video.captureStream() at 8 Mbps
                started = target_frame.evaluate("""() => {
                    const v = document.querySelector('video');
                    if (!v) return false;
                    v.muted = false;
                    v.volume = 1.0;
                    const stream = v.captureStream ? v.captureStream() : (v.mozCaptureStream ? v.mozCaptureStream() : null);
                    if (!stream) return false;
                    const mime = ['video/webm;codecs=h264,opus', 'video/webm;codecs=vp9,opus', 'video/webm;codecs=vp8,opus', 'video/webm'].find(m => MediaRecorder.isTypeSupported(m)) || '';
                    const rec = mime ? new MediaRecorder(stream, { mimeType: mime, videoBitsPerSecond: 8000000 }) : new MediaRecorder(stream);
                    window.__pyRec = rec;
                    rec.ondataavailable = async (ev) => {
                        if (ev.data && ev.data.size > 0) {
                            const buf = await ev.data.arrayBuffer();
                            const bytes = new Uint8Array(buf);
                            let bin = '';
                            for (let i = 0; i < bytes.length; i += 8192) {
                                bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 8192));
                            }
                            window.pyWriteChunk(btoa(bin));
                        }
                    };
                    rec.start(2000);
                    return true;
                }""")

                if not started:
                    print("Browser capture: MediaRecorder failed to start.")
                    browser.close()
                    return 1

                # Wait for duration_sec while chunks stream to disk (with 50s stall watchdog)
                elapsed = 0
                last_bw = bytes_written
                last_bw_ts = time.time()
                while elapsed < duration_sec:
                    step = min(5, duration_sec - elapsed)
                    page.wait_for_timeout(step * 1000)
                    elapsed += step
                    if bytes_written > last_bw:
                        last_bw = bytes_written
                        last_bw_ts = time.time()
                    elif (time.time() - last_bw_ts) >= 50 and elapsed >= 50:
                        print("Browser capture stalled (no new bytes for 50s), stopping to resume...")
                        break

                try:
                    target_frame.evaluate("() => { if (window.__pyRec && window.__pyRec.state !== 'inactive') window.__pyRec.stop(); }")
                    page.wait_for_timeout(2500)
                except Exception:
                    pass

            browser.close()
    except Exception as e:
        print(f"Browser capture error: {e}")
        return 1

    print(f"Browser capture finished: {bytes_written} bytes")
    return 0 if bytes_written > 10240 else 1


def record_single_segment(stream_url: str, drm_keys: list[str], referer: str, cookie: str, part_dir: str, save_name: str, duration_sec: int, raw_url: str = "") -> tuple[int, list[str]]:
    os.makedirs(part_dir, exist_ok=True)
    out_mp4 = os.path.join(part_dir, f"{save_name}.mp4")

    # WASM-scrambled players (prodigyliquise/ehgembxe/rigiy/trend*/wixmp segments) must be captured via browser
    is_wasm_scrambled = any(d in (stream_url + " " + referer + " " + raw_url).lower() for d in ("ehgembxe", "prodigyliquise", "rigiy", "trengdft", "gistero", "trend", "wixmp"))
    if is_wasm_scrambled and raw_url.startswith("http"):
        out_webm = os.path.join(part_dir, f"{save_name}.webm")
        rc = record_via_browser_capture(raw_url, out_webm, duration_sec)
        mp4s = remux_dir_to_mp4(part_dir)
        if mp4s:
            return rc, mp4s

    is_mpd = bool(re.search(r"\.mpd(\?|$|#)", stream_url, re.I)) or len(drm_keys) > 0
    needs_re = False
    target_url = stream_url
    if not is_mpd:
        target_url, needs_re = pick_best_hls_variant(stream_url, referer, cookie)

    seg_deadline = time.time() + duration_sec
    if is_mpd or needs_re:
        rc = run_n_m3u8dl(target_url, drm_keys, part_dir, save_name, duration_sec, referer, cookie)
        rem = int(seg_deadline - time.time())
        if rc != 0 and not drm_keys and rem >= 15 and not remux_dir_to_mp4(part_dir):
            print(f"N_m3u8DL-RE exited {rc}, falling back to ffmpeg ({rem}s left)...")
            rc = run_ffmpeg(target_url, out_mp4, rem, referer, cookie)
    else:
        rc = run_ffmpeg(target_url, out_mp4, duration_sec, referer, cookie)
        rem = int(seg_deadline - time.time())
        if rc != 0 and rem >= 15 and not remux_dir_to_mp4(part_dir):
            print(f"ffmpeg exited {rc}, falling back to N_m3u8DL-RE ({rem}s left)...")
            rc = run_n_m3u8dl(target_url, drm_keys, part_dir, save_name, rem, referer, cookie)

    mp4s = remux_dir_to_mp4(part_dir)
    if not mp4s and raw_url.startswith("http") and not re.search(r"\.(mpd|m3u8|mp4)(\?|$|#)", raw_url, re.I):
        print("Direct recorders failed on webpage URL, falling back to Browser MediaRecorder...")
        out_webm = os.path.join(part_dir, f"{save_name}.webm")
        rc = record_via_browser_capture(raw_url, out_webm, duration_sec)
        mp4s = remux_dir_to_mp4(part_dir)
    return rc, mp4s


def concat_mp4_parts(mp4_list: list[str], final_mp4: str) -> list[str]:
    """Concatenate multiple sub-part MP4s (from mid-chunk stream drops) into one clean MP4."""
    if len(mp4_list) <= 1:
        if len(mp4_list) == 1 and mp4_list[0] != final_mp4:
            shutil.move(mp4_list[0], final_mp4)
            return [final_mp4]
        return mp4_list

    list_file = final_mp4 + ".concat.txt"
    try:
        with open(list_file, "w", encoding="utf-8") as fh:
            for p in mp4_list:
                safe_p = p.replace("'", "'\\''")
                fh.write(f"file '{safe_p}'\n")
        res = subprocess.run([
            "ffmpeg", "-y", "-fflags", "+genpts", "-f", "concat", "-safe", "0", "-i", list_file,
            "-c", "copy", "-movflags", "+faststart", final_mp4,
        ])
        if res.returncode != 0 or not os.path.exists(final_mp4) or os.path.getsize(final_mp4) <= 10240:
            print("Stream-copy concat failed, re-encoding merged sub-parts cleanly...")
            res = subprocess.run([
                "ffmpeg", "-y", "-fflags", "+genpts", "-f", "concat", "-safe", "0", "-i", list_file,
                "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", final_mp4,
            ])
        if res.returncode == 0 and os.path.exists(final_mp4) and os.path.getsize(final_mp4) > 10240:
            for p in mp4_list:
                if p != final_mp4 and os.path.exists(p):
                    os.remove(p)
            return [final_mp4]
    except Exception as e:
        print(f"Concat warning: {e}")
    finally:
        if os.path.exists(list_file):
            os.remove(list_file)
    return mp4_list


def start_upload_worker() -> tuple[queue.Queue, threading.Thread]:
    """Serialized Google Drive upload worker so concurrent rclone calls never hit Drive rate limits."""
    uq = queue.Queue()

    def _worker():
        while True:
            item = uq.get()
            if item is None:
                uq.task_done()
                break
            try:
                upload_to_gdrive_now(item)
            except Exception as e:
                print(f"[Upload Worker] Error: {e}")
            finally:
                uq.task_done()

    t = threading.Thread(target=_worker, daemon=False)
    t.start()
    return uq, t


def run_continuous_hls_chunker(stream_ctx: dict, raw_url: str, raw_key: str, out_dir: str, safe_title: str, run_num: str, ist_tz, total_dur_min: int, job_budget_min: int, chunk_min: int, start_part_idx: int) -> tuple[bool, int]:
    """
    Continuous 15-second rolling HLS segmenter:
    - Keeps ONE continuous ffmpeg connection (auto-reconnecting/refreshing token only on real drops).
    - Assembles exact chunk_min MP4s with exact 15s overlap (1 shared 15s mini-segment between parts).
    - Works identically for 1m, 2m, 5m, 10m, 15m, 30m, 60m parts with ZERO missing clips.
    """
    seg_len = 15
    segs_per_part = max(1, (chunk_min * 60) // seg_len)
    roll_dir = os.path.join(out_dir, "_rolling_ts")
    os.makedirs(roll_dir, exist_ok=True)

    uq, ut = start_upload_worker()
    job_deadline = time.time() + (job_budget_min * 60)
    stop_event = threading.Event()
    any_recorded = False

    def feeder_loop():
        seg_start_num = 0
        while not stop_event.is_set() and time.time() < job_deadline:
            existing = sorted(f for f in os.listdir(roll_dir) if f.startswith("seg_") and f.endswith(".ts"))
            if existing:
                try:
                    last_num = int(existing[-1].split("_")[1].split(".")[0])
                    seg_start_num = last_num + 1
                except Exception:
                    pass

            with stream_ctx["lock"]:
                cur_url = stream_ctx["url"]
                cur_ref = stream_ctx["referer"]
                cur_cookie = stream_ctx["cookie"]

            best_url, _ = pick_best_hls_variant(cur_url, cur_ref, cur_cookie)
            hdr_lines = []
            if cur_ref:
                p = urllib.parse.urlparse(cur_ref)
                origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
                hdr_lines.append(f"Referer: {cur_ref}")
                if origin:
                    hdr_lines.append(f"Origin: {origin}")
            if cur_cookie:
                hdr_lines.append(f"Cookie: {cur_cookie}")

            rem_sec = max(30, int(job_deadline - time.time()) + 30)
            cmd = ["ffmpeg", "-y", "-user_agent", get_effective_ua()]
            if hdr_lines:
                cmd.extend(["-headers", "\r\n".join(hdr_lines) + "\r\n"])
            cmd.extend([
                "-reconnect", "1", "-reconnect_streamed", "1", "-reconnect_delay_max", "5",
                "-rw_timeout", "15000000",
                "-i", best_url,
                "-t", str(rem_sec),
                "-c", "copy",
                "-f", "segment",
                "-segment_time", str(seg_len),
                "-segment_start_number", str(seg_start_num),
                "-reset_timestamps", "1",
                os.path.join(roll_dir, "seg_%06d.ts"),
            ])
            print(f"[Continuous HLS] Starting segmenter from seg_{seg_start_num:06d}.ts ...")
            rc = run_with_wall_timeout(cmd, rem_sec + 25, watch_dir=roll_dir, stall_limit_sec=45, stop_event=stop_event)
            if stop_event.is_set() or time.time() >= job_deadline:
                break
            has_any_ts = any(f.startswith("seg_") and f.endswith(".ts") and os.path.getsize(os.path.join(roll_dir, f)) > 2048 for f in os.listdir(roll_dir))
            if rc != 0 and not has_any_ts and not any_recorded:
                print(f"[Continuous HLS] Segmenter failed immediately (exit {rc}, 0 segments); falling back to chunk worker...")
                break
            print("[Continuous HLS] Feeder ended/stalled early, refreshing URL/token and resuming...")
            try:
                u2, k2, r2, c2 = unwrap_stream_and_keys(raw_url, raw_key)
                with stream_ctx["lock"]:
                    stream_ctx["url"] = u2
                    stream_ctx["keys"] = k2
                    stream_ctx["referer"] = r2
                    stream_ctx["cookie"] = c2
                    stream_ctx["last_resolved"] = time.time()
            except Exception as e:
                print(f"[Continuous HLS] Token refresh warning: {e}")
            time.sleep(2)

    ft = threading.Thread(target=feeder_loop, daemon=False)
    ft.start()

    part_idx = start_part_idx
    next_seg_num = 0
    total_parts_target = max(1, (job_budget_min + chunk_min - 1) // chunk_min)

    def list_valid_segs():
        items = []
        for f in os.listdir(roll_dir):
            if f.startswith("seg_") and f.endswith(".ts"):
                p = os.path.join(roll_dir, f)
                try:
                    if os.path.getsize(p) > 2048:
                        items.append((int(f[4:-3]), f))
                except Exception:
                    pass
        items.sort(key=lambda x: x[0])
        return items

    def assemble_and_queue(seg_files: list[str], p_idx: int):
        nonlocal any_recorded
        if not seg_files:
            return
        ts = datetime.datetime.now(ist_tz).strftime("%d%b_%I-%M%p")
        part_prefix = f"{run_num}_P{p_idx}" if run_num else f"P{p_idx}"
        save_name = f"{part_prefix}_{safe_title}_{ts}" if safe_title != "Live_Match" else f"{part_prefix}_{ts}"
        out_mp4 = os.path.join(out_dir, f"{save_name}.mp4")
        list_file = os.path.join(roll_dir, f"concat_{p_idx}.txt")
        with open(list_file, "w", encoding="utf-8") as fh:
            for sf in seg_files:
                safe_p = os.path.join(roll_dir, sf).replace("'", "'\\''")
                fh.write(f"file '{safe_p}'\n")
        attempts = [
            ["ffmpeg", "-y", "-fflags", "+genpts", "-err_detect", "ignore_err", "-f", "concat", "-safe", "0", "-i", list_file, "-c", "copy", "-movflags", "+faststart", out_mp4],
            ["ffmpeg", "-y", "-fflags", "+genpts", "-err_detect", "ignore_err", "-f", "concat", "-safe", "0", "-i", list_file, "-c", "copy", "-bsf:a", "aac_adtstoasc", "-movflags", "+faststart", out_mp4],
            ["ffmpeg", "-y", "-fflags", "+genpts+discardcorrupt", "-err_detect", "ignore_err", "-f", "concat", "-safe", "0", "-i", list_file, "-c:v", "libx264", "-preset", "veryfast", "-crf", "20", "-c:a", "aac", "-b:a", "192k", "-movflags", "+faststart", out_mp4],
        ]
        for acmd in attempts:
            res = subprocess.run(acmd)
            if res.returncode == 0 and os.path.exists(out_mp4) and os.path.getsize(out_mp4) > 10240:
                any_recorded = True
                print(f"[Part {p_idx}] Ready ({len(seg_files)*seg_len}s approx) -> queued for Google Drive: {os.path.basename(out_mp4)}")
                uq.put(out_mp4)
                break
        if os.path.exists(list_file):
            os.remove(list_file)

    while part_idx < start_part_idx + total_parts_target:
        needed_end_seg = next_seg_num + segs_per_part  # exclusive segment number
        while ft.is_alive() and time.time() < job_deadline + 20:
            all_segs = list_valid_segs()
            completed = all_segs[:-1] if len(all_segs) > 1 else []
            if completed and completed[-1][0] >= needed_end_seg - 1:
                break
            time.sleep(2)

        all_segs = list_valid_segs()
        completed = all_segs[:-1] if (ft.is_alive() and len(all_segs) > 1) else all_segs
        avail = [(n, f) for n, f in completed if n >= next_seg_num]
        if not avail:
            if not ft.is_alive() or time.time() >= job_deadline + 20:
                break
            time.sleep(1)
            continue

        # Overlap: start 1 mini-segment (15s) earlier for Part 2+
        slice_start_seg = max(0, next_seg_num - 1) if part_idx > start_part_idx else next_seg_num
        slice_end_seg = min(avail[-1][0] + 1, next_seg_num + segs_per_part)
        batch = [f for n, f in completed if slice_start_seg <= n < slice_end_seg]
        assemble_and_queue(batch, part_idx)

        # Delete mini-segments older than slice_end_seg - 1 (keep last 1 for next part's 15s overlap!)
        keep_from_seg = max(0, slice_end_seg - 1)
        for n, old_f in completed:
            if n < keep_from_seg:
                try:
                    os.remove(os.path.join(roll_dir, old_f))
                except Exception:
                    pass

        next_seg_num = slice_end_seg
        part_idx += 1
        if not ft.is_alive() and not any(n >= next_seg_num for n, _ in all_segs):
            break

    stop_event.set()
    ft.join(timeout=30)
    shutil.rmtree(roll_dir, ignore_errors=True)
    uq.put(None)
    ut.join(timeout=900)
    return any_recorded, part_idx


def run_chunk_worker(stream_ctx: dict, raw_url: str, raw_key: str, is_wasm_player: bool, out_dir: str, part_dir: str, save_name: str, seg_sec: int, part_idx: int, state: dict, upload_queue: queue.Queue):
    """Record full seg_sec wall-clock duration (auto-resuming on early drops/expired tokens), remux to MP4, and upload live."""
    os.makedirs(part_dir, exist_ok=True)
    deadline = time.time() + seg_sec
    sub_idx = 0
    collected_mp4s = []

    while True:
        rem_sec = int(deadline - time.time())
        if rem_sec < 12:
            break
        sub_idx += 1
        sub_dir = os.path.join(part_dir, f"sub_{sub_idx}")
        sub_name = f"{save_name}_s{sub_idx}"

        with stream_ctx["lock"]:
            cur_url = stream_ctx["url"]
            cur_keys = list(stream_ctx["keys"])
            cur_ref = stream_ctx["referer"]
            cur_cookie = stream_ctx["cookie"]

        rc, mp4s = record_single_segment(cur_url, cur_keys, cur_ref, cur_cookie, sub_dir, sub_name, rem_sec, raw_url)
        for p in mp4s:
            dest_sub = os.path.join(part_dir, os.path.basename(p))
            shutil.move(p, dest_sub)
            collected_mp4s.append(dest_sub)
        shutil.rmtree(sub_dir, ignore_errors=True)

        # If we still have significant time left in this chunk, stream dropped or token expired -> refresh and resume!
        rem_after = int(deadline - time.time())
        if rem_after >= 15:
            print(f"Part {part_idx} sub_{sub_idx} ended early (exit {rc}, {rem_after}s left). Refreshing stream & resuming...")
            if not is_wasm_player:
                try:
                    u2, k2, r2, c2 = unwrap_stream_and_keys(raw_url, raw_key)
                    with stream_ctx["lock"]:
                        stream_ctx["url"] = u2
                        stream_ctx["keys"] = k2
                        stream_ctx["referer"] = r2
                        stream_ctx["cookie"] = c2
                        stream_ctx["last_resolved"] = time.time()
                except Exception as e:
                    print(f"Token refresh warning: {e}")
            time.sleep(3)
        else:
            break

    final_mp4 = os.path.join(part_dir, f"{save_name}.mp4")
    final_list = concat_mp4_parts(collected_mp4s, final_mp4)

    if final_list:
        state["any_recorded"] = True
        for p in final_list:
            dest_p = os.path.join(out_dir, os.path.basename(p))
            if p != dest_p:
                shutil.move(p, dest_p)
            upload_queue.put(dest_p)
    shutil.rmtree(part_dir, ignore_errors=True)


def main():
    raw_url = os.environ.get("STREAM_URL", "").strip()
    raw_key = os.environ.get("DRM_KEY", "").strip()
    title = os.environ.get("REC_TITLE", "Live_Match").strip()
    dur_min_str = os.environ.get("DURATION_MIN", "300").strip()
    chunk_min_str = os.environ.get("CHUNK_MIN", "0").strip()
    part_offset_str = os.environ.get("PART_OFFSET", "1").strip()

    if not raw_url:
        print("ERROR: STREAM_URL is empty")
        sys.exit(1)

    try:
        total_dur_min = max(1, min(1440, int(float(dur_min_str))))
    except ValueError:
        total_dur_min = 300
    try:
        chunk_min = max(0, min(300, int(float(chunk_min_str))))
    except ValueError:
        chunk_min = 0
    try:
        part_idx = max(1, int(float(part_offset_str)))
    except ValueError:
        part_idx = 1

    # Max 300 min (5h) per single GitHub job so 360-min timeout leaves buffer for upload & chaining
    job_budget_min = min(total_dur_min, 325 if chunk_min == 0 else 300)
    remaining_after_job = total_dur_min - job_budget_min

    out_dir = os.path.abspath("recordings")
    os.makedirs(out_dir, exist_ok=True)
    ist_tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
    run_num = os.environ.get("RUN_NUMBER", "").strip()
    safe_title = sanitize_filename(title)

    # Skip slow Playwright sniff if URL is a WASM-scrambled player (captured directly via Browser MediaRecorder)
    is_wasm_player = any(d in raw_url.lower() for d in ("ehgembxe", "prodigyliquise", "rigiy", "trengdft", "gistero", "trend"))

    # Single-file mode (chunk_minutes == 0)
    if chunk_min == 0:
        stream_url, drm_keys, referer, cookie = (raw_url, extract_drm_keys(raw_key), "", "") if is_wasm_player else unwrap_stream_and_keys(raw_url, raw_key)
        ts = datetime.datetime.now(ist_tz).strftime("%d%b_%I-%M%p")
        save_name = f"{run_num}_{safe_title}_{ts}" if (run_num and safe_title != "Live_Match") else (f"{run_num}_{ts}" if run_num else f"{safe_title}_{ts}")
        print(f"Title: {safe_title} | Single Mode | Max Duration: {job_budget_min} min | DRM Keys: {len(drm_keys)}")
        rc, mp4s = record_single_segment(stream_url, drm_keys, referer, cookie, out_dir, save_name, job_budget_min * 60, raw_url)
        if not mp4s:
            print(f"ERROR: Recording failed (exit {rc}) and no MP4 output was created.")
            sys.exit(1)
        print(f"Recording finished: {[os.path.basename(p) for p in mp4s]}")
        if remaining_after_job > 0:
            trigger_next_chain_job(raw_url, raw_key, title, remaining_after_job, chunk_min, part_idx + 1)
        return

    # Chunked mode: use Continuous 15s Rolling Segmenter for standard HLS (.m3u8) streams (zero missing parts, exact duration + 15s overlap!)
    init_url, init_keys, init_ref, init_cookie = (raw_url, extract_drm_keys(raw_key), "", "") if is_wasm_player else unwrap_stream_and_keys(raw_url, raw_key)
    stream_ctx = {
        "url": init_url,
        "keys": init_keys,
        "referer": init_ref,
        "cookie": init_cookie,
        "last_resolved": time.time(),
        "lock": threading.Lock(),
    }

    is_wasm_init = is_wasm_player or any(d in (init_url + " " + init_ref).lower() for d in ("ehgembxe", "prodigyliquise", "rigiy", "trengdft", "gistero", "trend", "wixmp"))
    is_mpd_init = bool(re.search(r"\.mpd(\?|$|#)", init_url, re.I)) or len(init_keys) > 0
    needs_re_init = False
    if not is_wasm_init and not is_mpd_init:
        _, needs_re_init = pick_best_hls_variant(init_url, init_ref, init_cookie)

    if not is_wasm_init and not is_mpd_init and not needs_re_init:
        print(f"Title: {safe_title} | Continuous HLS Segmenter: {chunk_min} min parts (15s overlap) | Job Budget: {job_budget_min} min | Total: {total_dur_min} min")
        ok, next_p = run_continuous_hls_chunker(stream_ctx, raw_url, raw_key, out_dir, safe_title, run_num, ist_tz, total_dur_min, job_budget_min, chunk_min, part_idx)
        if ok:
            if remaining_after_job > 0:
                trigger_next_chain_job(raw_url, raw_key, title, remaining_after_job, chunk_min, next_p)
            print("All chunks processed!")
            return
        print("Continuous HLS segmenter produced no MP4 output, falling back to N_m3u8DL-RE/Browser chunk mode...")

    # DASH / Multi-audio / Browser WASM chunked mode with serialized upload queue
    if chunk_min >= 2:
        overlap_sec = 28 if is_wasm_player else 20
    else:
        overlap_sec = 0
    print(f"Title: {safe_title} | Chunk Mode: {chunk_min} min parts ({overlap_sec}s overlap) | Job Budget: {job_budget_min} min | Total Requested: {total_dur_min} min")
    minutes_left = job_budget_min
    upload_queue, upload_thread = start_upload_worker()
    rec_threads = []
    state = {"any_recorded": False}

    while minutes_left > 0:
        seg_min = min(chunk_min, minutes_left)
        seg_sec = seg_min * 60
        ts = datetime.datetime.now(ist_tz).strftime("%d%b_%I-%M%p")
        part_prefix = f"{run_num}_P{part_idx}" if run_num else f"P{part_idx}"
        save_name = f"{part_prefix}_{safe_title}_{ts}" if safe_title != "Live_Match" else f"{part_prefix}_{ts}"
        part_dir = os.path.join(out_dir, f"part_{part_idx}")

        # Proactively refresh stream token every ~60 min for expiring URLs
        if not is_wasm_player and (time.time() - stream_ctx["last_resolved"]) > 3600:
            print("Refreshing stream token for next chunk...")
            try:
                u2, k2, r2, c2 = unwrap_stream_and_keys(raw_url, raw_key)
                with stream_ctx["lock"]:
                    stream_ctx["url"] = u2
                    stream_ctx["keys"] = k2
                    stream_ctx["referer"] = r2
                    stream_ctx["cookie"] = c2
                    stream_ctx["last_resolved"] = time.time()
            except Exception as e:
                print(f"Proactive token refresh warning: {e}")

        print(f"--- Starting Part {part_idx} ({seg_min} min, {overlap_sec}s overlap) -> {save_name}.mp4 ---")
        rt = threading.Thread(
            target=run_chunk_worker,
            args=(stream_ctx, raw_url, raw_key, is_wasm_player, out_dir, part_dir, save_name, seg_sec, part_idx, state, upload_queue),
            daemon=False,
        )
        rt.start()
        rec_threads.append(rt)

        has_more = (minutes_left - seg_min) > 0
        if has_more and overlap_sec > 0 and seg_sec > overlap_sec + 10:
            rt.join(timeout=seg_sec - overlap_sec)
        else:
            rt.join()

        minutes_left -= seg_min
        part_idx += 1

    for rt in rec_threads:
        rt.join()

    if remaining_after_job > 0 and state["any_recorded"]:
        trigger_next_chain_job(raw_url, raw_key, title, remaining_after_job, chunk_min, part_idx)

    upload_queue.put(None)
    upload_thread.join(timeout=900)

    if not state["any_recorded"]:
        print("ERROR: All chunks failed and no MP4 output was created.")
        sys.exit(1)

    print("All chunks processed!")


if __name__ == "__main__":
    main()
