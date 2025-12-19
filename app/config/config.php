<?php
/**
 * SOC Platform Configuration
 */

return [
    // Database Configuration
    'database' => [
        'host' => getenv('DB_HOST') ?: 'localhost',
        'port' => getenv('DB_PORT') ?: 3306,
        'name' => getenv('DB_NAME') ?: 'soc_platform',
        'user' => getenv('DB_USER') ?: 'soc_user',
        'pass' => getenv('DB_PASS') ?: 'secure_password',
        'charset' => 'utf8mb4',
    ],

    // Application Settings
    'app' => [
        'name' => 'SOC Platform',
        'version' => '1.0.0',
        'url' => getenv('APP_URL') ?: 'http://localhost:8080',
        'timezone' => 'Africa/Casablanca',
        'debug' => getenv('APP_DEBUG') ?: false,
        'secret_key' => getenv('APP_SECRET') ?: 'change-this-secret-key-in-production',
    ],

    // Session Configuration
    'session' => [
        'lifetime' => 3600, // 1 hour
        'secure' => true,
        'httponly' => true,
        'samesite' => 'Strict',
    ],

    // Encryption Key for API credentials
    'encryption' => [
        'method' => 'aes-256-cbc',
        'key' => getenv('ENCRYPTION_KEY') ?: 'your-32-character-encryption-key',
    ],

    // SLA Configuration (in minutes)
    'sla' => [
        'critical' => [
            'acknowledgment' => 5,
            'containment' => 30,
            'resolution' => 120,
        ],
        'high' => [
            'acknowledgment' => 15,
            'containment' => 60,
            'resolution' => 240,
        ],
        'medium' => [
            'acknowledgment' => 30,
            'containment' => 120,
            'resolution' => 480,
        ],
        'low' => [
            'acknowledgment' => 60,
            'containment' => 240,
            'resolution' => 1440,
        ],
    ],

    // Integration Templates
    'integration_templates' => [
        'siem' => [
            'logpoint' => [
                'name' => 'LogPoint SIEM',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'alerts' => '/api/v1/alerts',
                    'events' => '/api/v1/events',
                    'search' => '/api/v1/search',
                ],
            ],
            'splunk' => [
                'name' => 'Splunk Enterprise',
                'auth_type' => 'basic',
                'endpoints' => [
                    'search' => '/services/search/jobs',
                    'alerts' => '/services/alerts/fired_alerts',
                ],
            ],
            'elastic' => [
                'name' => 'Elastic SIEM',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'search' => '/_search',
                    'alerts' => '/.siem-signals*/_search',
                ],
            ],
            'qradar' => [
                'name' => 'IBM QRadar',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'offenses' => '/api/siem/offenses',
                    'events' => '/api/ariel/searches',
                ],
            ],
        ],
        'edr' => [
            'crowdstrike' => [
                'name' => 'CrowdStrike Falcon',
                'auth_type' => 'oauth2',
                'endpoints' => [
                    'detections' => '/detects/queries/detects/v1',
                    'hosts' => '/devices/queries/devices/v1',
                    'iocs' => '/indicators/queries/iocs/v1',
                ],
            ],
            'sentinelone' => [
                'name' => 'SentinelOne',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'threats' => '/web/api/v2.1/threats',
                    'agents' => '/web/api/v2.1/agents',
                ],
            ],
            'defender' => [
                'name' => 'Microsoft Defender',
                'auth_type' => 'oauth2',
                'endpoints' => [
                    'alerts' => '/api/alerts',
                    'machines' => '/api/machines',
                ],
            ],
            'symantec_atp' => [
                'name' => 'Symantec ATP',
                'auth_type' => 'oauth2',
                'endpoints' => [
                    'incidents' => '/atpapi/v2/incidents',
                    'events' => '/atpapi/v2/events',
                ],
            ],
        ],
        'ndr' => [
            'darktrace' => [
                'name' => 'Darktrace',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'alerts' => '/modelbreaches',
                    'devices' => '/devices',
                ],
            ],
            'vectra' => [
                'name' => 'Vectra AI',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'detections' => '/api/v2.2/detections',
                    'hosts' => '/api/v2.2/hosts',
                ],
            ],
            'extrahop' => [
                'name' => 'ExtraHop Reveal(x)',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'detections' => '/api/v1/detections',
                    'devices' => '/api/v1/devices',
                ],
            ],
        ],
        'soar' => [
            'palo_xsoar' => [
                'name' => 'Palo Alto XSOAR',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'incidents' => '/incidents',
                    'playbooks' => '/playbooks',
                ],
            ],
            'splunk_soar' => [
                'name' => 'Splunk SOAR',
                'auth_type' => 'basic',
                'endpoints' => [
                    'containers' => '/rest/container',
                    'playbooks' => '/rest/playbook',
                ],
            ],
            'swimlane' => [
                'name' => 'Swimlane',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'records' => '/api/records',
                    'playbooks' => '/api/playbooks',
                ],
            ],
        ],
        'firewall' => [
            'palo_alto' => [
                'name' => 'Palo Alto NGFW',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'logs' => '/api/?type=log',
                    'config' => '/api/?type=config',
                ],
            ],
            'fortinet' => [
                'name' => 'FortiGate',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'logs' => '/api/v2/log/traffic',
                    'threats' => '/api/v2/log/threat',
                ],
            ],
        ],
        'threat_intel' => [
            'virustotal' => [
                'name' => 'VirusTotal',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'file' => '/api/v3/files/{id}',
                    'url' => '/api/v3/urls/{id}',
                    'ip' => '/api/v3/ip_addresses/{ip}',
                    'domain' => '/api/v3/domains/{domain}',
                ],
            ],
            'alienvault_otx' => [
                'name' => 'AlienVault OTX',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'indicators' => '/api/v1/indicators',
                    'pulses' => '/api/v1/pulses/subscribed',
                ],
            ],
            'ibm_xforce' => [
                'name' => 'IBM X-Force Exchange',
                'auth_type' => 'basic',
                'endpoints' => [
                    'ip' => '/ipr/{ip}',
                    'url' => '/url/{url}',
                    'malware' => '/malware/{hash}',
                ],
            ],
            'misp' => [
                'name' => 'MISP',
                'auth_type' => 'api_key',
                'endpoints' => [
                    'events' => '/events/restSearch',
                    'attributes' => '/attributes/restSearch',
                ],
            ],
        ],
    ],

    // Workflow Node Types (n8n-like)
    'workflow_nodes' => [
        'triggers' => [
            'webhook' => ['name' => 'Webhook', 'icon' => 'webhook'],
            'schedule' => ['name' => 'Schedule', 'icon' => 'clock'],
            'siem_alert' => ['name' => 'SIEM Alert', 'icon' => 'alert'],
            'manual' => ['name' => 'Manual Trigger', 'icon' => 'play'],
        ],
        'actions' => [
            'http_request' => ['name' => 'HTTP Request', 'icon' => 'globe'],
            'api_call' => ['name' => 'API Call', 'icon' => 'api'],
            'send_email' => ['name' => 'Send Email', 'icon' => 'mail'],
            'create_ticket' => ['name' => 'Create Ticket', 'icon' => 'ticket'],
            'update_incident' => ['name' => 'Update Incident', 'icon' => 'edit'],
            'block_ip' => ['name' => 'Block IP', 'icon' => 'shield'],
            'isolate_host' => ['name' => 'Isolate Host', 'icon' => 'lock'],
            'lookup_ioc' => ['name' => 'IOC Lookup', 'icon' => 'search'],
            'enrich_data' => ['name' => 'Enrich Data', 'icon' => 'database'],
            'notify_team' => ['name' => 'Notify Team', 'icon' => 'bell'],
        ],
        'logic' => [
            'if_else' => ['name' => 'IF/ELSE', 'icon' => 'git-branch'],
            'switch' => ['name' => 'Switch', 'icon' => 'shuffle'],
            'loop' => ['name' => 'Loop', 'icon' => 'repeat'],
            'wait' => ['name' => 'Wait', 'icon' => 'clock'],
            'merge' => ['name' => 'Merge', 'icon' => 'git-merge'],
            'split' => ['name' => 'Split', 'icon' => 'git-fork'],
        ],
        'data' => [
            'set_variable' => ['name' => 'Set Variable', 'icon' => 'variable'],
            'json_parse' => ['name' => 'Parse JSON', 'icon' => 'code'],
            'transform' => ['name' => 'Transform Data', 'icon' => 'filter'],
            'aggregate' => ['name' => 'Aggregate', 'icon' => 'layers'],
        ],
    ],

    // Notification Channels
    'notifications' => [
        'email' => [
            'enabled' => true,
            'smtp_host' => getenv('SMTP_HOST') ?: 'smtp.example.com',
            'smtp_port' => getenv('SMTP_PORT') ?: 587,
            'smtp_user' => getenv('SMTP_USER') ?: '',
            'smtp_pass' => getenv('SMTP_PASS') ?: '',
            'from_address' => 'soc@example.com',
            'from_name' => 'SOC Platform',
        ],
        'slack' => [
            'enabled' => false,
            'webhook_url' => getenv('SLACK_WEBHOOK') ?: '',
        ],
        'teams' => [
            'enabled' => false,
            'webhook_url' => getenv('TEAMS_WEBHOOK') ?: '',
        ],
    ],

    // MITRE ATT&CK Mapping
    'mitre_tactics' => [
        'TA0001' => 'Initial Access',
        'TA0002' => 'Execution',
        'TA0003' => 'Persistence',
        'TA0004' => 'Privilege Escalation',
        'TA0005' => 'Defense Evasion',
        'TA0006' => 'Credential Access',
        'TA0007' => 'Discovery',
        'TA0008' => 'Lateral Movement',
        'TA0009' => 'Collection',
        'TA0010' => 'Exfiltration',
        'TA0011' => 'Command and Control',
        'TA0040' => 'Impact',
    ],
];
