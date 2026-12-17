# Cloud Stream Recorder → Google Drive (Zero-Cost, No Laptop)

Records live `.m3u8`, `.mpd` (including ClearKey DRM `kid:key`), or webpage streams for up to **5 hours 35 minutes** per run on free GitHub Actions (`ubuntu-latest`) and automatically uploads the `.mp4` directly to your **Google Drive**.

## 1-Time Free Setup (2 Minutes)

### Step 1: Add Google Drive `rclone.conf` Secret
1. Generate a Google Drive `rclone.conf` (one time on phone/PC via Termux or rclone):
   ```bash
   rclone config
   # New remote -> name: gdrive -> type: drive -> follow OAuth login
   rclone config show gdrive
   ```
2. Copy the output (starting from `[gdrive]` ... to `token = {...}`).
3. Go to **GitHub Repo → Settings → Secrets and variables → Actions → New repository secret**:
   - **Name**: `GDRIVE_RCLONE_CONF`
   - **Value**: paste your `rclone.conf` content.

### Step 2: Start Recording from Phone (2 Ways)
- **Way A (Direct on GitHub — No token needed)**:
  Open **Actions → Cloud Stream Recorder (to Google Drive) → Run workflow**, paste `stream_url`, optional `drm_key` (`kid:key`), `title`, and `duration_minutes` (default `300` = 5 hours).
- **Way B (Web UI)**:
  Enable GitHub Pages (`main` branch root) or open `index.html`, paste a Fine-grained GitHub Token (`Actions: Read & Write` on this repo), and click **Start Cloud Recording**.

Once started, you can close your phone completely — the video records in the cloud and uploads straight to your Google Drive folder (`CricfreexRecordings`).
