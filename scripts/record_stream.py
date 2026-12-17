import base64
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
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


def unwrap_stream_and_keys(raw_url: str, raw_key: str) -> tuple[str, list[str], str]:
    url = raw_url.strip()
    referer = ""
    keys = extract_drm_keys(raw_key)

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

    # If still a webpage (not .m3u8/.mpd/.mp4), scrape 1-2 hops for media + DRM key
    if not re.search(r"\.(m3u8|mpd|mp4|ts)(\?|$|#)", url, re.I):
        for target in [url]:
            try:
                resp = requests.get(target, headers={"User-Agent": UA}, timeout=15)
                if resp.ok and resp.text:
                    body = unpack_html(resp.text)
                    keys.extend(extract_drm_keys(body))
                    media = re.findall(r"https?://[^\s'\"<>\\]+\.(?:mpd|m3u8)(?:[^\s'\"<>\\]*)?", body, re.I)
                    if media:
                        referer = target
                        url = media[0].replace("\\/", "/")
                        break
                    iframes = re.findall(r"<iframe[^>]+src=[\"']([^\"']+)[\"']", body, re.I)
                    for ifr in iframes[:3]:
                        if ifr.startswith("//"):
                            ifr = "https:" + ifr
                        elif ifr.startswith("/"):
                            ifr = urllib.parse.urljoin(target, ifr)
                        if ifr.startswith("http"):
                            r2 = requests.get(ifr, headers={"User-Agent": UA, "Referer": target}, timeout=12)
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

    # Deduplicate keys preserving order
    dedup_keys = list(dict.fromkeys(keys))
    return url, dedup_keys, referer


def sanitize_filename(name: str) -> str:
    clean = re.sub(r"[^a-zA-Z0-9._-]+", "_", (name or "Live_Match").strip()).strip("_")
    return clean[:80] or "Live_Match"


def format_hms(total_seconds: int) -> str:
    h = total_seconds // 3600
    m = (total_seconds % 3600) // 60
    s = total_seconds % 60
    return f"{h:02d}:{m:02d}:{s:02d}"


def run_n_m3u8dl(url: str, keys: list[str], out_dir: str, save_name: str, duration_sec: int, referer: str = "") -> int:
    re_bin = shutil.which("N_m3u8DL-RE")
    if not re_bin:
        print("N_m3u8DL-RE not found in PATH")
        return 127
    cmd = [
        re_bin,
        url,
        "--save-dir", out_dir,
        "--save-name", save_name,
        "--live-real-time-merge",
        "--live-pipe-mux",
        "--live-record-limit", format_hms(duration_sec),
        "-M", "format=mp4",
        "--no-log",
        "-H", f"User-Agent: {UA}",
    ]
    if referer:
        p = urllib.parse.urlparse(referer)
        origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
        cmd.extend(["-H", f"Referer: {referer}"])
        if origin:
            cmd.extend(["-H", f"Origin: {origin}"])
    for k in keys:
        cmd.extend(["--key", k])
    print("Starting N_m3u8DL-RE recording...")
    proc = subprocess.run(cmd)
    return proc.returncode


def run_ffmpeg(url: str, out_path: str, duration_sec: int, referer: str = "") -> int:
    hdr_lines = []
    if referer:
        p = urllib.parse.urlparse(referer)
        origin = f"{p.scheme}://{p.netloc}" if p.scheme and p.netloc else ""
        hdr_lines.append(f"Referer: {referer}")
        if origin:
            hdr_lines.append(f"Origin: {origin}")
    cmd = [
        "ffmpeg", "-y",
        "-user_agent", UA,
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
    proc = subprocess.run(cmd)
    return proc.returncode


def main():
    raw_url = os.environ.get("STREAM_URL", "").strip()
    raw_key = os.environ.get("DRM_KEY", "").strip()
    title = os.environ.get("REC_TITLE", "Live_Match").strip()
    dur_min_str = os.environ.get("DURATION_MIN", "300").strip()

    if not raw_url:
        print("ERROR: STREAM_URL is empty")
        sys.exit(1)

    try:
        dur_min = int(float(dur_min_str))
    except ValueError:
        dur_min = 300
    dur_min = max(1, min(335, dur_min))
    duration_sec = dur_min * 60

    stream_url, drm_keys, referer = unwrap_stream_and_keys(raw_url, raw_key)
    ist_tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
    ts = datetime.datetime.now(ist_tz).strftime("%d%b_%I-%M%p")
    run_num = os.environ.get("RUN_NUMBER", "").strip()
    safe_title = sanitize_filename(title)
    if run_num:
        save_name = f"{run_num}_{safe_title}_{ts}" if safe_title != "Live_Match" else f"{run_num}_{ts}"
    else:
        save_name = f"{safe_title}_{ts}"
    out_dir = os.path.abspath("recordings")
    os.makedirs(out_dir, exist_ok=True)
    out_mp4 = os.path.join(out_dir, f"{save_name}.mp4")

    print(f"Title: {safe_title} | Max Duration: {dur_min} min ({format_hms(duration_sec)}) | DRM Keys: {len(drm_keys)}")

    is_mpd = bool(re.search(r"\.mpd(\?|$|#)", stream_url, re.I)) or len(drm_keys) > 0
    if is_mpd:
        rc = run_n_m3u8dl(stream_url, drm_keys, out_dir, save_name, duration_sec, referer)
        if rc != 0 and not drm_keys:
            print(f"N_m3u8DL-RE exited {rc}, falling back to ffmpeg...")
            rc = run_ffmpeg(stream_url, out_mp4, duration_sec, referer)
    else:
        rc = run_ffmpeg(stream_url, out_mp4, duration_sec, referer)
        if rc != 0:
            print(f"ffmpeg exited {rc}, falling back to N_m3u8DL-RE...")
            rc = run_n_m3u8dl(stream_url, drm_keys, out_dir, save_name, duration_sec, referer)

    # Remux any .ts / .mkv output into clean .mp4 before uploading to Google Drive
    for fname in sorted(os.listdir(out_dir)):
        if fname.endswith((".ts", ".mkv")):
            src_path = os.path.join(out_dir, fname)
            if os.path.getsize(src_path) > 10240:
                mp4_target = os.path.splitext(src_path)[0] + ".mp4"
                print(f"Remuxing {fname} -> {os.path.basename(mp4_target)} ...")
                remux = subprocess.run([
                    "ffmpeg", "-y", "-i", src_path,
                    "-c", "copy", "-movflags", "+faststart",
                    mp4_target
                ])
                if remux.returncode == 0 and os.path.exists(mp4_target) and os.path.getsize(mp4_target) > 10240:
                    os.remove(src_path)

    recorded = [f for f in os.listdir(out_dir) if f.endswith((".mp4", ".ts", ".mkv")) and os.path.getsize(os.path.join(out_dir, f)) > 10240]
    if not recorded:
        print(f"ERROR: Recording failed (exit {rc}) and no output file was created.")
        sys.exit(1)

    print(f"Recording finished: {recorded}")


if __name__ == "__main__":
    main()
