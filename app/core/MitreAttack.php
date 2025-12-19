<?php
/**
 * MITRE ATT&CK Framework Integration
 * Maps incidents to tactics, techniques, and procedures
 */

namespace App\Core;

class MitreAttack
{
    private Database $db;
    
    // MITRE ATT&CK Enterprise Matrix v14
    private array $tactics = [
        'TA0043' => ['name' => 'Reconnaissance', 'shortname' => 'recon'],
        'TA0042' => ['name' => 'Resource Development', 'shortname' => 'resource-dev'],
        'TA0001' => ['name' => 'Initial Access', 'shortname' => 'initial-access'],
        'TA0002' => ['name' => 'Execution', 'shortname' => 'execution'],
        'TA0003' => ['name' => 'Persistence', 'shortname' => 'persistence'],
        'TA0004' => ['name' => 'Privilege Escalation', 'shortname' => 'priv-esc'],
        'TA0005' => ['name' => 'Defense Evasion', 'shortname' => 'defense-evasion'],
        'TA0006' => ['name' => 'Credential Access', 'shortname' => 'cred-access'],
        'TA0007' => ['name' => 'Discovery', 'shortname' => 'discovery'],
        'TA0008' => ['name' => 'Lateral Movement', 'shortname' => 'lateral-movement'],
        'TA0009' => ['name' => 'Collection', 'shortname' => 'collection'],
        'TA0011' => ['name' => 'Command and Control', 'shortname' => 'c2'],
        'TA0010' => ['name' => 'Exfiltration', 'shortname' => 'exfiltration'],
        'TA0040' => ['name' => 'Impact', 'shortname' => 'impact'],
    ];

    // Common techniques mapped to detection scenarios
    private array $techniqueMappings = [
        // Phishing
        'phishing' => [
            'T1566' => 'Phishing',
            'T1566.001' => 'Spearphishing Attachment',
            'T1566.002' => 'Spearphishing Link',
            'T1566.003' => 'Spearphishing via Service',
        ],
        // Credential Access
        'authentication' => [
            'T1110' => 'Brute Force',
            'T1110.001' => 'Password Guessing',
            'T1110.003' => 'Password Spraying',
            'T1078' => 'Valid Accounts',
            'T1556' => 'Modify Authentication Process',
        ],
        // Malware
        'malware' => [
            'T1204' => 'User Execution',
            'T1204.001' => 'Malicious Link',
            'T1204.002' => 'Malicious File',
            'T1059' => 'Command and Scripting Interpreter',
            'T1547' => 'Boot or Logon Autostart Execution',
        ],
        // Lateral Movement
        'lateral_movement' => [
            'T1021' => 'Remote Services',
            'T1021.001' => 'Remote Desktop Protocol',
            'T1021.002' => 'SMB/Windows Admin Shares',
            'T1021.004' => 'SSH',
            'T1550' => 'Use Alternate Authentication Material',
            'T1550.002' => 'Pass the Hash',
            'T1550.003' => 'Pass the Ticket',
        ],
        // Data Exfiltration
        'exfiltration' => [
            'T1041' => 'Exfiltration Over C2 Channel',
            'T1048' => 'Exfiltration Over Alternative Protocol',
            'T1567' => 'Exfiltration Over Web Service',
            'T1020' => 'Automated Exfiltration',
        ],
        // Reconnaissance
        'reconnaissance' => [
            'T1595' => 'Active Scanning',
            'T1595.001' => 'Scanning IP Blocks',
            'T1595.002' => 'Vulnerability Scanning',
            'T1046' => 'Network Service Discovery',
        ],
        // Privilege Escalation
        'privilege_escalation' => [
            'T1068' => 'Exploitation for Privilege Escalation',
            'T1548' => 'Abuse Elevation Control Mechanism',
            'T1134' => 'Access Token Manipulation',
        ],
        // Command and Control
        'c2' => [
            'T1071' => 'Application Layer Protocol',
            'T1071.001' => 'Web Protocols',
            'T1571' => 'Non-Standard Port',
            'T1573' => 'Encrypted Channel',
            'T1105' => 'Ingress Tool Transfer',
        ],
        // Impact
        'ransomware' => [
            'T1486' => 'Data Encrypted for Impact',
            'T1490' => 'Inhibit System Recovery',
            'T1489' => 'Service Stop',
        ],
    ];

    public function __construct()
    {
        $this->db = Database::getInstance();
    }

    /**
     * Get all tactics
     */
    public function getTactics(): array
    {
        return $this->tactics;
    }

    /**
     * Get techniques for a specific category
     */
    public function getTechniquesForCategory(string $category): array
    {
        $category = strtolower(str_replace(' ', '_', $category));
        return $this->techniqueMappings[$category] ?? [];
    }

    /**
     * Auto-map incident to MITRE techniques based on category and indicators
     */
    public function mapIncident(array $incident): array
    {
        $mappings = [];
        $category = strtolower($incident['category'] ?? '');
        $subcategory = strtolower($incident['subcategory'] ?? '');
        $description = strtolower($incident['description'] ?? '');
        $iocs = $incident['iocs'] ?? [];

        // Category-based mapping
        $categoryMappings = [
            'phishing' => 'phishing',
            'authentification' => 'authentication',
            'malware' => 'malware',
            'attaque' => 'lateral_movement',
            'comportement suspect' => 'reconnaissance',
            'ransomware' => 'ransomware',
        ];

        foreach ($categoryMappings as $key => $techniqueGroup) {
            if (stripos($category, $key) !== false || stripos($subcategory, $key) !== false) {
                $techniques = $this->techniqueMappings[$techniqueGroup] ?? [];
                foreach ($techniques as $id => $name) {
                    $mappings[] = [
                        'technique_id' => $id,
                        'technique_name' => $name,
                        'confidence' => 'high',
                        'source' => 'category_match',
                    ];
                }
            }
        }

        // Keyword-based detection from description
        $keywordMappings = [
            'brute force' => ['T1110', 'Brute Force'],
            'password spray' => ['T1110.003', 'Password Spraying'],
            'rdp' => ['T1021.001', 'Remote Desktop Protocol'],
            'ssh' => ['T1021.004', 'SSH'],
            'powershell' => ['T1059.001', 'PowerShell'],
            'cmd' => ['T1059.003', 'Windows Command Shell'],
            'ransomware' => ['T1486', 'Data Encrypted for Impact'],
            'lateral' => ['T1021', 'Remote Services'],
            'exfil' => ['T1041', 'Exfiltration Over C2 Channel'],
            'scan' => ['T1046', 'Network Service Discovery'],
            'golden ticket' => ['T1558.001', 'Golden Ticket'],
            'pass the hash' => ['T1550.002', 'Pass the Hash'],
            'mimikatz' => ['T1003', 'OS Credential Dumping'],
            'beacon' => ['T1071.001', 'Web Protocols'],
            'c2' => ['T1071', 'Application Layer Protocol'],
        ];

        foreach ($keywordMappings as $keyword => $technique) {
            if (stripos($description, $keyword) !== false) {
                $mappings[] = [
                    'technique_id' => $technique[0],
                    'technique_name' => $technique[1],
                    'confidence' => 'medium',
                    'source' => 'keyword_match',
                ];
            }
        }

        // Remove duplicates
        $unique = [];
        foreach ($mappings as $m) {
            $unique[$m['technique_id']] = $m;
        }

        return array_values($unique);
    }

    /**
     * Get tactic for a technique
     */
    public function getTacticForTechnique(string $techniqueId): ?array
    {
        $tacticMappings = [
            'T1566' => 'TA0001', // Phishing -> Initial Access
            'T1110' => 'TA0006', // Brute Force -> Credential Access
            'T1078' => 'TA0001', // Valid Accounts -> Initial Access
            'T1059' => 'TA0002', // Command Interpreter -> Execution
            'T1021' => 'TA0008', // Remote Services -> Lateral Movement
            'T1041' => 'TA0010', // Exfil over C2 -> Exfiltration
            'T1046' => 'TA0007', // Network Discovery -> Discovery
            'T1486' => 'TA0040', // Ransomware -> Impact
            'T1071' => 'TA0011', // App Layer Protocol -> C2
            'T1550' => 'TA0008', // Alt Auth Material -> Lateral Movement
        ];

        // Get base technique ID
        $baseId = explode('.', $techniqueId)[0];
        $tacticId = $tacticMappings[$baseId] ?? null;

        if ($tacticId && isset($this->tactics[$tacticId])) {
            return array_merge(['id' => $tacticId], $this->tactics[$tacticId]);
        }

        return null;
    }

    /**
     * Get ATT&CK Navigator layer JSON for incidents
     */
    public function generateNavigatorLayer(array $incidentIds): array
    {
        $techniques = [];
        
        foreach ($incidentIds as $id) {
            $incident = $this->db->fetch("SELECT * FROM incidents WHERE id = ?", [$id]);
            if ($incident) {
                $incident['iocs'] = json_decode($incident['iocs'] ?? '[]', true);
                $mappings = $this->mapIncident($incident);
                foreach ($mappings as $m) {
                    $tid = $m['technique_id'];
                    if (!isset($techniques[$tid])) {
                        $techniques[$tid] = ['count' => 0, 'name' => $m['technique_name']];
                    }
                    $techniques[$tid]['count']++;
                }
            }
        }

        // Generate Navigator-compatible layer
        $layer = [
            'name' => 'SOC Incidents Heat Map',
            'version' => '4.4',
            'domain' => 'enterprise-attack',
            'description' => 'Techniques observed in SOC incidents',
            'techniques' => [],
        ];

        $maxCount = max(array_column($techniques, 'count')) ?: 1;

        foreach ($techniques as $tid => $data) {
            $score = ($data['count'] / $maxCount) * 100;
            $layer['techniques'][] = [
                'techniqueID' => $tid,
                'score' => $score,
                'comment' => "Observed in {$data['count']} incident(s)",
                'color' => $this->getHeatColor($score),
            ];
        }

        return $layer;
    }

    /**
     * Get heat map color based on score
     */
    private function getHeatColor(float $score): string
    {
        if ($score >= 75) return '#dc2626'; // Red
        if ($score >= 50) return '#ea580c'; // Orange
        if ($score >= 25) return '#eab308'; // Yellow
        return '#22c55e'; // Green
    }

    /**
     * Get technique details from MITRE API
     */
    public function fetchTechniqueDetails(string $techniqueId): ?array
    {
        $url = "https://attack.mitre.org/techniques/" . str_replace('.', '/', $techniqueId);
        
        // In production, implement actual API call to MITRE ATT&CK STIX data
        // For now, return cached/static data
        return [
            'id' => $techniqueId,
            'url' => $url,
            'mitigations' => [],
            'detection' => '',
        ];
    }

    /**
     * Save MITRE mappings for an incident
     */
    public function saveMappings(int $incidentId, array $mappings): void
    {
        $incident = $this->db->fetch("SELECT * FROM incidents WHERE id = ?", [$incidentId]);
        if (!$incident) return;

        $enrichment = json_decode($incident['enrichment_data'] ?? '{}', true);
        $enrichment['mitre_attack'] = $mappings;

        $this->db->update(
            'incidents',
            ['enrichment_data' => json_encode($enrichment)],
            'id = ?',
            [$incidentId]
        );
    }
}
