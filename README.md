# SOC Platform

A comprehensive Security Operations Center (SOC) platform with workflow automation, playbook management, and multi-vendor integration support.

![SOC Dashboard](docs/images/dashboard.png)

## 🚀 Features

### Dashboard & Monitoring
- **Real-time incident tracking** with severity-based prioritization
- **KPI monitoring** (MTTD, MTTR, MTTC, SLA compliance)
- **Integration health status** at a glance
- **Trend analysis** with interactive charts

### Incident Management
- Full incident lifecycle management (Create → Assign → Contain → Resolve → Close)
- **Automatic playbook assignment** based on incident category
- **SLA tracking** with breach alerts
- **Timeline & audit trail** for all actions
- Task management with automation support

### Playbooks
Based on your ONDA SOC playbooks:
- **Phishing Response**
- **Suspicious Network Activity**
- **Suspicious Account Activity**
- **Suspicious System Activity**
- **Brand & Digital Footprint Monitoring**
- **DGSSI Alert Processing**

Each playbook includes:
- Structured task workflows
- Phase-based organization (Identification → Containment → Eradication → Recovery → Lessons Learned)
- Responsible party assignment (T1/T2/T3)
- SLA definitions per task
- Automation hooks

### Workflow Engine (n8n-like)
Visual workflow builder supporting:

**Triggers:**
- Webhook
- Schedule (Cron)
- SIEM Alert
- Manual

**Actions:**
- HTTP Request
- API Call (to any integration)
- Block IP (via Firewall)
- Isolate Host (via EDR)
- IOC Lookup (Threat Intel)
- Send Email
- Create Ticket
- Update Incident

**Logic:**
- IF/ELSE conditions
- Switch/Case
- Loop
- Wait/Delay
- Merge/Split

### Integrations

Pre-configured templates for:

| Category | Supported Vendors |
|----------|------------------|
| **SIEM** | LogPoint, Splunk, Elastic SIEM, IBM QRadar |
| **EDR** | CrowdStrike Falcon, SentinelOne, Microsoft Defender, Symantec ATP |
| **NDR** | Darktrace, Vectra AI, ExtraHop Reveal(x) |
| **SOAR** | Palo Alto XSOAR, Splunk SOAR, Swimlane |
| **Firewall** | Palo Alto NGFW, FortiGate, Cisco ASA |
| **Threat Intel** | VirusTotal, AlienVault OTX, IBM X-Force, MISP |

Adding custom integrations:
```php
$integrations->registerIntegration([
    'name' => 'My Custom SIEM',
    'type' => 'siem',
    'vendor' => 'custom',
    'api_url' => 'https://api.mysiem.com',
    'auth_type' => 'api_key',
    'api_key' => 'your-api-key'
]);
```

### RACI Matrix
Role-based responsibility matrix for SOC activities:
- SOC Manager
- Analyst Tier 1/2/3
- RSSI
- Point of Contact
- IT Operations

### Threat Intelligence
- IOC database with multiple types (IP, Domain, URL, Hash, Email, CVE)
- Multi-source lookup (VirusTotal, OTX, X-Force)
- Confidence and severity scoring
- Automatic enrichment in workflows

## 📦 Installation

### Prerequisites
- Docker & Docker Compose
- Git

### Quick Start

1. **Clone the repository:**
```bash
git clone https://github.com/your-org/soc-platform.git
cd soc-platform
```

2. **Configure environment:**
```bash
cp .env.example .env
# Edit .env with your settings
```

3. **Start the platform:**
```bash
docker-compose up -d
```

4. **Access the platform:**
- Dashboard: http://localhost:8080
- phpMyAdmin: http://localhost:8081 (dev profile)

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `DB_PASSWORD` | MySQL user password | `SecureSOC2024!` |
| `MYSQL_ROOT_PASSWORD` | MySQL root password | `RootSOC2024!` |
| `APP_URL` | Application URL | `http://localhost:8080` |
| `APP_SECRET` | Session encryption key | - |
| `ENCRYPTION_KEY` | API credentials encryption | - |

## 🔧 Configuration

### Adding a New Integration

1. Navigate to **Integrations** in the sidebar
2. Click **Add Integration**
3. Select the integration type and vendor
4. Enter API credentials
5. Test the connection

### Creating a Playbook

1. Navigate to **Playbooks**
2. Click **New Playbook**
3. Define tasks with:
   - Task name and details
   - Responsible party (T1/T2/T3)
   - Phase (Identification/Containment/etc.)
   - SLA requirements
   - Automation configuration

### Building a Workflow

1. Navigate to **Workflows**
2. Drag nodes from the palette to the canvas
3. Connect nodes to define the flow
4. Configure each node's properties
5. Save and activate

Example workflow for automatic IP blocking:
```
[SIEM Alert] → [IOC Lookup] → [IF malicious] → [Block IP] → [Update Incident]
                                    ↓
                              [Log & Close]
```

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                     SOC Platform                            │
├─────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   Dashboard  │  │   Incidents  │  │   Playbooks  │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │   Workflows  │  │ Integrations │  │ Threat Intel │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
├─────────────────────────────────────────────────────────────┤
│                    API Layer (REST)                         │
├─────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐      │
│  │  Incident    │  │  Workflow    │  │ Integration  │      │
│  │  Manager     │  │  Engine      │  │ Engine       │      │
│  └──────────────┘  └──────────────┘  └──────────────┘      │
├─────────────────────────────────────────────────────────────┤
│                    Database Layer                           │
│  ┌──────────────┐  ┌──────────────┐                        │
│  │    MySQL     │  │    Redis     │                        │
│  └──────────────┘  └──────────────┘                        │
└─────────────────────────────────────────────────────────────┘
                           │
        ┌──────────────────┼──────────────────┐
        ▼                  ▼                  ▼
   ┌─────────┐       ┌─────────┐       ┌─────────┐
   │  SIEM   │       │   EDR   │       │   NDR   │
   └─────────┘       └─────────┘       └─────────┘
```

## 📊 Database Schema

Key tables:
- `incidents` - Security incidents with full lifecycle data
- `incident_tasks` - Tasks executed for each incident
- `incident_timeline` - Audit trail of all actions
- `playbooks` - Playbook definitions
- `playbook_tasks` - Tasks within each playbook
- `workflow_automations` - Workflow definitions (nodes, connections)
- `workflow_executions` - Execution logs
- `integrations` - External system connections
- `threat_intel` - IOC database
- `assets` - Asset inventory
- `kpi_definitions` / `kpi_values` - Performance metrics
- `raci_matrix` - Responsibility assignments

## 🔒 Security Considerations

1. **API Credentials**: All API keys are encrypted using AES-256-CBC
2. **Session Security**: HTTP-only, Secure, SameSite cookies
3. **Input Validation**: All inputs sanitized and validated
4. **Rate Limiting**: API endpoints rate-limited
5. **Audit Logging**: All actions logged with user attribution

## 🛣️ Roadmap

- [ ] MITRE ATT&CK mapping for incidents
- [ ] Automated threat hunting queries
- [ ] Machine learning-based alert prioritization
- [ ] Mobile app for on-call analysts
- [ ] Slack/Teams integration for notifications
- [ ] PDF report generation
- [ ] Multi-tenant support

## 📝 API Reference

### Incidents
```
GET    /api/incidents              - List incidents (with filters)
GET    /api/incidents/{id}         - Get incident details
POST   /api/incidents              - Create incident
PUT    /api/incidents/{id}         - Update incident
POST   /api/incidents/{id}/assign  - Assign to analyst
POST   /api/incidents/{id}/escalate - Escalate incident
```

### Workflows
```
GET    /api/workflows              - List workflows
GET    /api/workflows/{id}         - Get workflow details
POST   /api/workflows              - Create workflow
PUT    /api/workflows/{id}         - Update workflow
POST   /api/workflows/{id}/execute - Execute workflow
```

### Integrations
```
GET    /api/integrations           - List integrations
POST   /api/integrations           - Add integration
POST   /api/integrations/{id}/test - Test connectivity
POST   /api/integrations/{id}/request - Make API request
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🙏 Acknowledgments

- Built for ONDA SOC operations
- Inspired by n8n workflow automation
- Uses Chart.js for visualizations
- Icons by Font Awesome
