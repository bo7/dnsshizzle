# DNS Pattern Analysis - Digital Footprint Detective

> **A Father-Daughter Project**: Teaching digital privacy and forensic analysis through DNS query patterns

Built together with my 15-year-old daughter to demonstrate **what your apps reveal about you** through simple DNS queries - even when you think they're "doing nothing."

[![Python](https://img.shields.io/badge/python-3.11-blue.svg)](https://www.python.org/)
[![Flask](https://img.shields.io/badge/flask-3.1-green.svg)](https://flask.palletsprojects.com/)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

---

## The Discovery

**Question**: "Dad, how can you tell what I'm doing on my phone just from the Wi-Fi router?"

**Answer**: This project.

DNS queries are like digital breadcrumbs. Every time an app communicates with the internet, it leaves traces that reveal:
- Which apps you're using (WhatsApp, Messenger, Instagram)
- When you're chatting vs making calls
- How much apps "phone home" even when idle
- Your activity patterns throughout the day
- Background maintenance vs actual usage

---

## Key Features

### 1. **Real-Time Activity Monitoring**
Live visualization of chat platform usage across all devices on your network.

![Chat Platform Timeline](docs/screenshots/chat-platforms.png)
*10-minute interval tracking of messaging app activity*

### 2. **Smart Call Detection Algorithm**
Uses temporal clustering to distinguish WhatsApp voice/video calls from photos and voice messages:
- **Algorithm**: Media queries within 5-minute windows = sustained call activity
- **Accuracy**: ~70% call detection from DNS patterns alone
- **Innovation**: No packet inspection needed - pure DNS analysis

```python
# Temporal Clustering Logic
WITH media_queries AS (
    SELECT timestamp,
           LAG(timestamp) OVER (ORDER BY timestamp) as prev_timestamp,
           (julianday(timestamp) - julianday(LAG(timestamp))) * 86400 as seconds_since_prev
    FROM dns_queries
    WHERE domain LIKE 'media-%'
)
SELECT CASE
    WHEN seconds_since_prev <= 300 THEN 'Voice/Video Call'
    ELSE 'Photo/Media'
END as activity_type
```

### 3. **"Rauschen" Analysis - The Eye-Opener**
Visual proof of how much apps communicate in the background:

**WhatsApp**: 28% background overhead
**Messenger**: 47% background overhead (almost 1:1 noise-to-signal ratio!)

![Overhead Analysis](docs/screenshots/overhead-chart.png)
*Red = Background "calling home" | Green = Actual user activity*

### 4. **Facebook/Messenger Ecosystem Mapping**
Detailed breakdown of the Facebook infrastructure:
- `mqtt.c10r.facebook.com` - Real-time chat sync
- `star.c10r.facebook.com` - Voice/video calls
- `chat-e2ee.facebook.com` - End-to-end encrypted messaging
- `z-p-*.facebook.com` - E2EE session management
- `dgw.c10r.facebook.com` - Message delivery gateway

### 5. **Cross-Device Tracking**
Monitor multiple devices and identify usage patterns:
- Device fingerprinting via unique IDs
- Activity correlation across devices
- Family usage insights

---

## What We Learned (The Educational Journey)

### Technical Skills
- **SQL Window Functions**: Using `LAG()` for time-series analysis
- **Data Visualization**: Chart.js for interactive dashboards
- **API Design**: RESTful endpoints with Flask
- **Docker**: Containerization and deployment
- **Cron Jobs**: Automated data collection every 10 minutes

### Privacy Insights
1. **Background Activity is Significant**: Messenger uses as much bandwidth for background sync as actual messaging
2. **DNS Never Lies**: Even with HTTPS/TLS, DNS queries reveal app usage patterns
3. **Metadata is Powerful**: You don't need message content to understand behavior
4. **Call Detection is Possible**: Usage patterns reveal activity types without packet inspection
5. **Digital Footprints Persist**: Every tap generates dozens of DNS queries

### Real-World Applications
- **Parental Monitoring**: Understanding kids' app usage without invasive spying
- **Network Forensics**: Investigating suspicious activity on home networks
- **Privacy Awareness**: Teaching digital literacy through hands-on analysis
- **Data Efficiency**: Identifying apps that waste bandwidth/battery

---

## Technical Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    ControlD DNS API                      │
│              (Analytics Endpoint - CSV Feed)             │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────┐
│              Data Collection Layer                       │
│  • Fetch last 24h DNS queries every 10 min (cron)      │
│  • Delta loading (INSERT OR IGNORE)                     │
│  • Pattern detection & classification                    │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────┐
│                 SQLite Database                          │
│  • dns_queries: Raw query logs (~50K records/week)     │
│  • chat_patterns: Known platform signatures            │
│  • Indexes: timestamp, domain, device_id               │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────┐
│              Analysis Engine (Flask)                     │
│  • Call detection algorithm (clustering)                │
│  • Overhead analysis (signal vs noise)                  │
│  • Device activity correlation                          │
│  • Real-time aggregations                               │
└─────────────────────┬───────────────────────────────────┘
                      │
                      ▼
┌─────────────────────────────────────────────────────────┐
│          Web Dashboard (Chart.js + HTML)                 │
│  • Live activity charts (10-min intervals)              │
│  • Overhead comparison (stacked bars)                   │
│  • WhatsApp call detection (line chart)                │
│  • Platform statistics (tables)                         │
└─────────────────────────────────────────────────────────┘
```

---

## Installation & Setup

### Step 1: ControlD Account Setup

This project requires a **ControlD** account to access DNS query logs via their Analytics API.

#### 1.1 Create a ControlD Account

1. Visit [https://controld.com](https://controld.com)
2. Click **Sign Up** (free tier available)
3. Verify your email address
4. Complete account setup

#### 1.2 Configure Your DNS

**Option A: Router-Level (Recommended)**
1. Log into your ControlD dashboard
2. Go to **Services** → **Resolvers**
3. Copy your Custom DNS resolver IPs (e.g., `76.76.2.XXX` and `76.76.10.XXX`)
4. Configure your router's DNS settings:
   - Log into your router (usually `192.168.1.1` or `192.168.0.1`)
   - Find DNS settings (often under **WAN** or **Internet** settings)
   - Replace existing DNS servers with ControlD IPs
   - Save and reboot router

**Option B: Device-Level**
1. Configure DNS on individual devices:
   - **Windows**: Network Settings → Adapter Options → DNS
   - **macOS**: System Preferences → Network → Advanced → DNS
   - **Linux**: `/etc/resolv.conf` or NetworkManager
   - **iOS/Android**: WiFi Settings → Configure DNS

#### 1.3 Get Your API Credentials

**Endpoint ID:**
1. Log into [https://controld.com](https://controld.com)
2. Go to **Services** → **Resolvers**
3. Click on your resolver name
4. Copy the **Endpoint ID** (format: `abc123def456`)

**Access Token:**
1. In ControlD dashboard, go to **Account** → **API & Integrations**
2. Click **Generate API Token**
3. Give it a name (e.g., "DNS Pattern Analysis")
4. Select scope: **Read-only access to Analytics**
5. Click **Create Token**
6. **IMPORTANT**: Copy the token immediately (shown only once!)
7. Store it securely (you'll need it for configuration)

**Example:**
```
Endpoint ID:    abc123def456
Access Token:   cld_tk_1234567890abcdefghijklmnopqrstuvwxyz
```

---

### Step 2: Docker Installation

#### 2.1 Install Docker (Linux - Ubuntu/Debian)

```bash
# Update system packages
sudo apt-get update
sudo apt-get install -y ca-certificates curl gnupg

# Add Docker's official GPG key
sudo install -m 0755 -d /etc/apt/keyrings
curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg
sudo chmod a+r /etc/apt/keyrings/docker.gpg

# Add Docker repository
echo \
  "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
  $(. /etc/os-release && echo "$VERSION_CODENAME") stable" | \
  sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

# Install Docker Engine
sudo apt-get update
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin

# Verify installation
sudo docker --version
sudo docker compose version
```

#### 2.2 Install Docker (macOS)

1. Download **Docker Desktop for Mac** from [https://www.docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop)
2. Open the `.dmg` file and drag Docker to Applications
3. Launch Docker Desktop from Applications
4. Follow the setup wizard
5. Verify installation:
```bash
docker --version
docker compose version
```

#### 2.3 Install Docker (Windows)

1. Download **Docker Desktop for Windows** from [https://www.docker.com/products/docker-desktop](https://www.docker.com/products/docker-desktop)
2. Run the installer
3. Enable **WSL 2** backend if prompted
4. Restart your computer
5. Launch Docker Desktop
6. Verify installation in PowerShell:
```powershell
docker --version
docker compose version
```

---

### Step 3: Project Setup

#### 3.1 Clone the Repository

```bash
# Choose your installation directory
cd /opt  # Linux/Server (use sudo if needed)
# OR
cd ~/projects  # macOS/Linux (local development)
# OR
cd C:\Projects  # Windows

# Clone the repository
git clone https://github.com/yourusername/dns-pattern-analysis.git
cd dns-pattern-analysis
```

#### 3.2 Create Configuration File

```bash
# Create config.yaml from example
cp config.yaml.example config.yaml

# Edit with your favorite editor
nano config.yaml  # or vim, code, notepad++
```

**IMPORTANT - Security:**
- **Never commit `config.yaml` with real credentials to Git!**
- Use `config.yaml-example` as template (included in repo)
- Alternatively, use `.env` file (see Security section below)

**config.yaml example:**
```yaml
database:
  path: "/app/data/dnspattern.db"  # Docker path (don't change if using Docker)

api:
  base_url: "analytics.controld.com"
  endpoint_id: "abc123def456"  # Replace with YOUR endpoint ID
  access_token: "cld_tk_1234567890abcdefghijklmnopqrstuvwxyz"  # Replace with YOUR token
  timeout: 30
  retry_attempts: 3

analysis:
  unknown_keywords:
    - "chat"
    - "messenger"
    - "signal"
    - "telegram"
    - "discord"
  min_occurrences_unknown: 5
```

**IMPORTANT**: Replace `endpoint_id` and `access_token` with your actual credentials from Step 1.3!

#### 3.3 Initialize Database (Docker Method)

```bash
# Build and start the container
docker compose up -d

# Initialize database (runs automatically on first start)
docker exec -it dnsapp python3 scripts/init_database.py

# Verify database creation
docker exec -it dnsapp ls -lh /app/data/
# Should show: dnspattern.db
```

#### 3.4 Initialize Database (Manual Method - No Docker)

If not using Docker, install Python dependencies and initialize manually:

```bash
# Install Python 3.11+ (if not installed)
# Ubuntu/Debian:
sudo apt-get install -y python3.11 python3-pip

# macOS (using Homebrew):
brew install python@3.11

# Install project dependencies
pip3 install flask requests

# Initialize database
python3 scripts/init_database.py

# Verify database creation
ls -lh data/
# Should show: dnspattern.db
```

---

### Step 4: Automated Data Collection (Cronjob Setup)

The system fetches DNS query logs every 10 minutes via cronjob.

#### 4.1 Docker Deployment (Recommended)

**Cronjob is automatically configured in Docker container!**

The Dockerfile includes this cron entry:
```bash
*/10 * * * * cd /app/scripts && /usr/local/bin/python3 collect_dns_data.py >> /app/logs/cron.log 2>&1
```

**Verify cron is running:**
```bash
# Check if cron service is active in container
docker exec -it dnsapp service cron status

# Watch logs in real-time
docker exec -it dnsapp tail -f /app/logs/cron.log

# Manual test run
docker exec -it dnsapp python3 scripts/collect_dns_data.py
```

#### 4.2 Manual Cronjob Setup (Linux/macOS)

If running without Docker, setup cron manually:

```bash
# Open crontab editor
crontab -e

# Add this line (replace /path/to with actual path):
*/10 * * * * cd /opt/dns-pattern-analysis/scripts && /usr/bin/python3 collect_dns_data.py >> /opt/dns-pattern-analysis/logs/cron.log 2>&1

# Save and exit (Ctrl+X, then Y, then Enter in nano)

# Verify cron job is scheduled
crontab -l

# Create logs directory if it doesn't exist
mkdir -p /opt/dns-pattern-analysis/logs

# Test the collection script manually
cd /opt/dns-pattern-analysis/scripts
python3 collect_dns_data.py

# Watch logs
tail -f /opt/dns-pattern-analysis/logs/cron.log
```

**Cron Schedule Explanation:**
- `*/10 * * * *` = Every 10 minutes
- `*/5 * * * *` = Every 5 minutes (more frequent)
- `0 * * * *` = Every hour (less frequent)

#### 4.3 Windows Task Scheduler

For Windows, use Task Scheduler instead of cron:

1. Open **Task Scheduler** (search in Start menu)
2. Click **Create Basic Task**
3. Name: "DNS Pattern Collection"
4. Trigger: **Recurring** → **Every 10 minutes**
5. Action: **Start a program**
   - Program: `python.exe`
   - Arguments: `C:\Projects\dns-pattern-analysis\scripts\collect_dns_data.py`
   - Start in: `C:\Projects\dns-pattern-analysis\scripts`
6. Click **Finish**

---

### Step 5: Start the Dashboard

#### 5.1 Docker Deployment

```bash
# Start the container (if not already running)
docker compose up -d

# View logs
docker compose logs -f dnsapp

# Verify container is running
docker ps | grep dnsapp
```

**Access the dashboard:**
- Local: http://localhost:1901
- Remote: http://YOUR_SERVER_IP:1901

#### 5.2 Manual Deployment (No Docker)

```bash
# Start Flask app
cd /opt/dns-pattern-analysis
python3 app.py

# Or run in background
nohup python3 app.py > logs/app.log 2>&1 &

# Check if running
ps aux | grep app.py
```

**Access the dashboard:**
- http://localhost:5001

---

### Step 6: Verification & Testing

#### 6.1 Verify Data Collection

```bash
# Check database has data (Docker)
docker exec -it dnsapp sqlite3 /app/data/dnspattern.db "SELECT COUNT(*) FROM dns_queries;"

# Check database has data (Manual)
sqlite3 data/dnspattern.db "SELECT COUNT(*) FROM dns_queries;"

# Should return a number > 0 after first collection runs
```

#### 6.2 Test API Endpoints

```bash
# Test summary endpoint
curl http://localhost:1901/api/summary | jq

# Test platforms endpoint
curl http://localhost:1901/api/platforms | jq

# Test overhead analysis
curl http://localhost:1901/api/overhead-analysis | jq

# Expected output: JSON with query statistics
```

#### 6.3 Check Logs

```bash
# Docker logs
docker compose logs -f dnsapp

# Cron logs (Docker)
docker exec -it dnsapp tail -f /app/logs/cron.log

# Manual installation logs
tail -f /opt/dns-pattern-analysis/logs/cron.log
tail -f /opt/dns-pattern-analysis/logs/app.log
```

---

### Troubleshooting

#### Data Collection Issues

**Problem**: No data appearing in dashboard

**Solutions:**
1. Verify API credentials are correct in `config.yaml`
2. Check ControlD account has DNS queries (test by browsing websites)
3. Verify endpoint ID matches your resolver
4. Test data collection manually:
```bash
# Docker
docker exec -it dnsapp python3 scripts/collect_dns_data.py

# Manual
python3 scripts/collect_dns_data.py
```
5. Check cron logs for errors

**Problem**: API authentication errors

**Solutions:**
1. Regenerate API token in ControlD dashboard
2. Ensure token has Analytics read permissions
3. Update `access_token` in `config.yaml`
4. Restart container: `docker compose restart`

#### Docker Issues

**Problem**: Container won't start

**Solutions:**
1. Check Docker daemon is running: `sudo systemctl status docker`
2. View logs: `docker compose logs dnsapp`
3. Rebuild container: `docker compose down && docker compose build && docker compose up -d`
4. Check port 1901 is available: `netstat -tuln | grep 1901`

**Problem**: Permission denied errors

**Solutions:**
```bash
# Fix data directory permissions
sudo chown -R 1000:1000 /opt/dns-pattern-analysis/data
sudo chmod -R 755 /opt/dns-pattern-analysis/data
```

---

### Production Deployment Checklist

- [ ] ControlD account created and DNS configured
- [ ] API token generated with Analytics access
- [ ] Docker installed and running
- [ ] config.yaml configured with correct credentials
- [ ] Database initialized successfully
- [ ] First data collection completed (wait 10-15 minutes)
- [ ] Dashboard accessible via browser
- [ ] Cronjob running and logs updating
- [ ] Firewall allows port 1901 (if remote access needed)
- [ ] SSL/TLS configured (optional, for HTTPS)

**Next**: Wait 24 hours for meaningful data, then explore the dashboard!

---

## Security & Credential Management

### Protecting Your API Credentials

This project uses `.gitignore` to prevent accidentally committing sensitive credentials to Git.

#### What's Protected

The following files are **automatically excluded** from Git commits:

```
.env                    # Environment variables
config.yaml             # Configuration with credentials
config/config.json      # Alternative config format
data/*.db               # SQLite database files
logs/*.log              # Log files with potential sensitive data
```

#### Configuration Options

**Option 1: Using config.yaml (Recommended)**

```bash
# Copy the example file
cp config.yaml-example config.yaml

# Edit with your credentials
nano config.yaml
```

The `.gitignore` ensures `config.yaml` with real credentials is never committed.

**Option 2: Using .env File**

```bash
# Copy the example file
cp .env-example .env

# Edit with your credentials
nano .env
```

**.env file format:**
```bash
CONTROLD_ENDPOINT_ID=your_endpoint_id_here
CONTROLD_ACCESS_TOKEN=your_access_token_here
DATABASE_PATH=/app/data/dnspattern.db
API_BASE_URL=analytics.controld.com
```

#### Before Committing to Git

Always verify sensitive files are ignored:

```bash
# Check what would be committed
git status

# Verify .gitignore is working
git check-ignore -v config.yaml .env

# Should output:
# .gitignore:2:config.yaml    config.yaml
# .gitignore:1:.env            .env
```

#### What Gets Committed

These **safe template files** are included in the repository:
- `config.yaml-example` - Configuration template with placeholder credentials
- `.env-example` - Environment variable template
- `.gitignore` - Protection rules for sensitive files

#### Sharing Credentials Securely

If working in a team:
1. **Never** share credentials via Git commits
2. Use secure password managers (1Password, LastPass, Bitwarden)
3. Share credentials via encrypted channels only
4. Regenerate API tokens periodically
5. Use separate tokens for development and production

---

## Configuration

```yaml
# config.yaml
database:
  path: "/var/www/dnspattern/data/dnspattern.db"

api:
  base_url: "analytics.controld.com"
  endpoint_id: "your_endpoint_id_here"
  access_token: "your_access_token"
  timeout: 30
  retry_attempts: 3

analysis:
  unknown_keywords:
    - "chat"
    - "messenger"
    - "signal"
  min_occurrences_unknown: 5
```

---

## Data Collection Details

### DNS Query Schema
```sql
CREATE TABLE dns_queries (
    id INTEGER PRIMARY KEY,
    query_id TEXT UNIQUE NOT NULL,
    timestamp DATETIME NOT NULL,
    device_id TEXT,
    domain TEXT NOT NULL,
    query_type TEXT,
    response_status TEXT,
    blocked BOOLEAN,
    category TEXT,
    protocol TEXT,
    client_ip TEXT,
    asn INTEGER,
    isp TEXT,
    country TEXT,
    city TEXT
);
```

### Chat Platform Patterns
```sql
CREATE TABLE chat_patterns (
    id INTEGER PRIMARY KEY,
    domain TEXT NOT NULL,
    tool_name TEXT,  -- "WhatsApp", "Messenger", etc.
    tool_category TEXT,  -- "known", "unknown"
    first_seen DATETIME,
    last_seen DATETIME,
    query_count INTEGER,
    device_count INTEGER,
    detection_confidence REAL
);
```

### Known Platform Signatures

| Platform | DNS Pattern | Activity Type |
|----------|-------------|---------------|
| **WhatsApp** | `chat.cdn.whatsapp.net` | Messaging |
| | `media-*.cdn.whatsapp.net` | Calls/Photos |
| | `dit.whatsapp.net` | Telemetry (Overhead) |
| | `g.whatsapp.net` | Keep-alive (Overhead) |
| **Messenger** | `mqtt.c10r.facebook.com` | Real-time chat |
| | `star.c10r.facebook.com` | Voice/Video calls |
| | `chat-e2ee.facebook.com` | E2EE messages |
| | `z-p-*.facebook.com` | E2EE sessions |
| | `dgw.c10r.facebook.com` | Message gateway |
| **Signal** | `chat.signal.org` | Messaging |
| **Telegram** | `web.telegram.org` | Web client |
| **Discord** | `discord.gg` | Invites |
| **Slack** | `*.slack.com` | Workspace |
| **Teams** | `teams.microsoft.com` | Meetings |

---

## Analysis Algorithms

### 1. Call Detection (Temporal Clustering)
```python
def detect_calls(media_queries):
    """
    Cluster media queries by temporal proximity
    - Window: 5 minutes (300 seconds)
    - Assumption: Sustained media activity = voice/video call
    - Result: ~70% accuracy vs ground truth
    """
    calls = []
    for i in range(1, len(media_queries)):
        time_diff = (media_queries[i].timestamp -
                     media_queries[i-1].timestamp).total_seconds()
        if time_diff <= 300:
            calls.append(media_queries[i])
    return calls
```

### 2. Overhead Analysis (Signal vs Noise)
```python
def calculate_overhead(queries):
    """
    Classify queries into:
    - User Activity: Chat, calls, media transfer
    - Overhead: Telemetry, sync, config, keep-alive

    Returns: {
        'content': user_activity_count,
        'overhead': background_count,
        'ratio': overhead_percentage
    }
    """
    service_domains = [
        'dit.whatsapp.net',      # Telemetry
        'mmx-ds.cdn.whatsapp.net',  # Sync
        'g.whatsapp.net',        # Keep-alive
        'static.whatsapp.net',   # Assets
        'graph.facebook.com',    # Analytics
        'config.facebook.com'    # Configuration
    ]

    overhead = [q for q in queries if any(d in q.domain for d in service_domains)]
    content = [q for q in queries if q not in overhead]

    return {
        'content': len(content),
        'overhead': len(overhead),
        'ratio': len(overhead) / len(queries) * 100
    }
```

### 3. Device Fingerprinting
```python
def identify_devices(queries):
    """
    Group queries by device_id and analyze:
    - Activity patterns (time of day)
    - App preferences (most used platforms)
    - Device type hints (iOS vs Android)
    """
    devices = {}
    for query in queries:
        if query.device_id not in devices:
            devices[query.device_id] = {
                'queries': [],
                'platforms': set(),
                'first_seen': query.timestamp,
                'last_seen': query.timestamp
            }
        devices[query.device_id]['queries'].append(query)
        # Platform detection logic...
    return devices
```

---

## Performance & Scale

### Current Metrics
- **Database Size**: ~50MB per month (~600K queries)
- **Query Performance**: <100ms for real-time aggregations
- **Dashboard Load Time**: <1s with full week of data
- **Memory Usage**: ~150MB (Flask + SQLite)
- **Data Collection**: ~10s every 10 minutes

### Optimizations
- **WAL Mode**: Write-Ahead Logging for concurrent reads
- **Indexes**: `timestamp`, `domain`, `device_id`, composite indexes
- **Delta Loading**: INSERT OR IGNORE for deduplication
- **Batch Processing**: 1000 records per transaction

---

## Educational Use Cases

### For Students (Ages 14-18)
1. **Introduction to Networking**: DNS, protocols, client-server architecture
2. **Data Science Basics**: SQL queries, aggregations, time-series analysis
3. **Privacy Awareness**: Understanding digital footprints and metadata
4. **Web Development**: HTML, CSS, JavaScript, REST APIs
5. **DevOps**: Docker, cron jobs, deployment, monitoring

### For Parents
1. **Screen Time Insights**: Understand app usage without reading messages
2. **Safety Monitoring**: Detect new apps or unusual patterns
3. **Digital Literacy**: Teaching kids about online privacy
4. **Bandwidth Management**: Identify data-heavy applications

### For Educators
1. **Cybersecurity Course**: Real-world forensics and analysis
2. **Database Design**: Schema design, indexing, optimization
3. **Data Visualization**: Chart selection, UX design
4. **Ethics Discussion**: Privacy vs monitoring, consent, transparency

---

## Privacy & Ethics

### Design Principles
- **No Content Inspection**: Only DNS metadata, never message content
- **Local Storage**: All data stays on your infrastructure
- **Transparent**: Family members know monitoring is active
- **Educational**: Focus on learning, not spying
- **Consent**: Discussed and agreed upon with daughter before building

### What We DON'T Collect
- Message content
- Call audio/video
- Photos or media files
- Passwords or credentials
- HTTPS/TLS payload data

### What We CAN Infer
- App usage (which platforms)
- Activity timing (when active)
- Communication patterns (frequency)
- Device identification (who's who)
- Call vs message activity (patterns)

### Legal Considerations
- **Home Network**: Legal to monitor your own network
- **Parental Monitoring**: Varies by jurisdiction (consult local laws)
- **Workplace**: Requires employee consent in most regions
- **Public Deployment**: Consider GDPR, CCPA, data protection laws

---

## API Endpoints

### `/api/summary`
Overall statistics (total queries, devices, date range)

```json
{
  "total_queries": 52341,
  "unique_domains": 1847,
  "devices": 4,
  "first_seen": "2025-10-23T08:15:00Z",
  "last_seen": "2025-10-30T09:02:15Z"
}
```

### `/api/platforms`
Top chat platforms by usage

```json
[
  {
    "tool_name": "WhatsApp",
    "tool_category": "known",
    "query_count": 1285,
    "device_count": 2,
    "first_seen": "2025-10-23T08:30:00Z",
    "last_seen": "2025-10-30T09:00:00Z"
  }
]
```

### `/api/overhead-analysis`
Background overhead vs user activity

```json
{
  "whatsapp": {
    "overhead": 48,
    "content": 125,
    "total": 173,
    "overhead_percent": 27.7
  },
  "messenger": {
    "overhead": 261,
    "content": 294,
    "total": 555,
    "overhead_percent": 47.0
  }
}
```

### `/api/whatsapp-analysis`
Detailed WhatsApp activity with call detection

```json
{
  "labels": ["08:00", "08:10", "08:20", ...],
  "datasets": [
    {
      "label": "Voice/Video Calls",
      "data": [0, 0, 3, 5, 2, ...]
    },
    {
      "label": "Photos/Media",
      "data": [1, 0, 0, 1, ...]
    },
    {
      "label": "Messaging",
      "data": [15, 23, 18, ...]
    }
  ]
}
```

---

## Development

### Project Structure
```
dns-pattern-analysis/
├── app.py                    # Flask web application
├── config.yaml               # Configuration file
├── docker-compose.yml        # Docker orchestration
├── Dockerfile                # Container definition
├── requirements.txt          # Python dependencies
├── scripts/
│   ├── init_database.py      # Database initialization
│   ├── collect_dns_data.py   # Data collection script
│   ├── analyze_facebook.py   # Facebook ecosystem analysis
│   ├── detect_web_login.py   # Web-based login detection
│   └── config_manager.py     # Configuration management
├── templates/
│   └── index.html            # Dashboard UI
├── data/
│   └── dnspattern.db         # SQLite database
└── logs/
    └── cron.log              # Collection logs
```

### Adding New Platform Detection

1. **Add to `chat_patterns` table**:
```sql
INSERT INTO chat_patterns (domain, tool_name, tool_category, detection_confidence)
VALUES ('app.zoom.us', 'Zoom', 'known', 1.0);
```

2. **Update SQL queries** in `get_chat_platforms()`:
```python
cursor.execute("""
    SELECT tool_name, COUNT(*) as count
    FROM dns_queries q
    JOIN chat_patterns cp ON q.domain LIKE '%' || cp.domain
    WHERE cp.tool_name = 'Zoom'
    GROUP BY tool_name
""")
```

3. **Add color mapping** in `index.html`:
```javascript
const colorMap = {
    'Zoom': 'rgb(45, 140, 255)',  // Zoom blue
    // ...
};
```

### Testing

```bash
# Test data collection
python3 scripts/collect_dns_data.py

# Test Flask app locally
python3 app.py

# Check database
sqlite3 data/dnspattern.db "SELECT COUNT(*) FROM dns_queries;"

# Test API endpoints
curl http://localhost:5001/api/summary | jq
curl http://localhost:5001/api/overhead-analysis | jq
```

---

## Lessons Learned

### Technical Challenges
1. **Call Detection Accuracy**: Distinguishing calls from photos required temporal analysis
2. **Background Noise**: Surprising amount of maintenance traffic from apps
3. **Device Identification**: ControlD device IDs are stable but opaque
4. **Time Zones**: UTC timestamps required careful handling
5. **Performance**: Window functions in SQLite required optimization

### Surprising Discoveries
1. **Messenger Overhead**: Nearly 50% of traffic is background activity
2. **WhatsApp Efficiency**: Only 28% overhead, much better than Messenger
3. **Call Patterns**: Video calls generate 5-10x more DNS queries than photos
4. **Keep-Alive Frequency**: Apps ping home every 2-5 minutes when idle
5. **E2EE Domains**: Separate infrastructure for encrypted messaging

### Future Improvements
- [ ] Machine learning for call detection (improve from 70% to 90%+)
- [ ] Instagram DM pattern detection
- [ ] TikTok usage analysis
- [ ] Anomaly detection (unusual activity alerts)
- [ ] Mobile app (React Native dashboard)
- [ ] Export reports (PDF generation)
- [ ] Multi-user support (family profiles)

---

## Contributing

This started as a father-daughter project, but we welcome contributions!

### Areas We'd Love Help With
- **New Platform Detection**: Add signatures for more apps
- **Visualization Ideas**: Better charts and insights
- **Performance**: Optimize queries for larger datasets
- **Documentation**: Improve setup guides
- **Testing**: Add unit and integration tests

### How to Contribute
1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-idea`)
3. Make your changes with clear commit messages
4. Add tests if applicable
5. Submit a pull request

---

## License

MIT License - See [LICENSE](LICENSE) file

**TL;DR**: Use freely, modify as needed, share improvements back!

---

## Acknowledgments

- **My Daughter**: For being curious, patient, and asking great questions
- **ControlD**: For providing the DNS analytics platform
- **Chart.js**: For beautiful, responsive charts
- **Flask**: For making Python web apps simple
- **SQLite**: For reliable, fast local database

---

## Contact

**Questions? Ideas? Found a bug?**

- Email: [your.email@example.com](mailto:your.email@example.com)
- Twitter: [@yourhandle](https://twitter.com/yourhandle)
- Discussions: [GitHub Discussions](https://github.com/yourusername/dns-pattern-analysis/discussions)

---

## Star History

If this project helped you understand DNS patterns or teach digital literacy, consider giving it a star!

---

**Built with love by a dad and his daughter, one DNS query at a time.**

*"The best way to teach privacy is to show what's already visible."*
