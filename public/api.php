<?php
/**
 * API Router
 * RESTful API endpoints for SOC Platform
 */

require_once __DIR__ . '/../app/core/Database.php';
require_once __DIR__ . '/../app/core/IntegrationEngine.php';
require_once __DIR__ . '/../app/core/WorkflowEngine.php';
require_once __DIR__ . '/../app/core/IncidentManager.php';
require_once __DIR__ . '/../app/core/MitreAttack.php';
require_once __DIR__ . '/../app/core/NotificationService.php';
require_once __DIR__ . '/../app/core/ReportGenerator.php';

use App\Core\Database;
use App\Core\IntegrationEngine;
use App\Core\WorkflowEngine;
use App\Core\IncidentManager;
use App\Core\MitreAttack;
use App\Core\NotificationService;
use App\Core\ReportGenerator;

header('Content-Type: application/json');
header('Access-Control-Allow-Origin: *');
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, Authorization');

if ($_SERVER['REQUEST_METHOD'] === 'OPTIONS') {
    http_response_code(200);
    exit;
}

$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
$uri = str_replace('/api', '', $uri);
$method = $_SERVER['REQUEST_METHOD'];
$input = json_decode(file_get_contents('php://input'), true) ?? [];

try {
    $db = Database::getInstance();
    $incidents = new IncidentManager();
    $integrations = new IntegrationEngine();
    $workflows = new WorkflowEngine();
    $mitre = new MitreAttack();
    $notifications = new NotificationService();
    $reports = new ReportGenerator();

    // Route matching
    $routes = [
        // Dashboard
        'GET:/dashboard/stats' => fn() => $incidents->getDashboardStats(),
        
        // MITRE ATT&CK
        'GET:/mitre/tactics' => fn() => $mitre->getTactics(),
        'GET:/mitre/techniques/{category}' => fn($cat) => $mitre->getTechniquesForCategory($cat),
        'POST:/mitre/map-incident/{id}' => function($id) use ($mitre, $db) {
            $incident = $db->fetch("SELECT * FROM incidents WHERE id = ?", [$id]);
            if (!$incident) return ['error' => 'Incident not found'];
            $incident['iocs'] = json_decode($incident['iocs'] ?? '[]', true);
            $mappings = $mitre->mapIncident($incident);
            $mitre->saveMappings((int)$id, $mappings);
            return $mappings;
        },
        'GET:/mitre/navigator-layer' => function() use ($mitre, $db) {
            $incidentIds = array_column(
                $db->fetchAll("SELECT id FROM incidents WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)"),
                'id'
            );
            return $mitre->generateNavigatorLayer($incidentIds);
        },
        
        // Reports
        'GET:/reports/incident/{id}' => fn($id) => ['url' => $reports->generateIncidentReport((int)$id)],
        'GET:/reports/monthly/{year}/{month}' => fn($y, $m) => ['url' => $reports->generateMonthlyReport((int)$y, (int)$m)],
        'POST:/reports/executive' => fn() => ['url' => $reports->generateExecutiveReport(
            $GLOBALS['input']['start_date'],
            $GLOBALS['input']['end_date']
        )],
        
        // Notifications
        'POST:/notifications/send' => fn() => $notifications->notify($GLOBALS['input']),
        'POST:/notifications/slack' => fn() => $notifications->sendSlack($GLOBALS['input']),
        'POST:/notifications/teams' => fn() => $notifications->sendTeams($GLOBALS['input']),
        
        // Incidents
        'GET:/incidents' => function() use ($incidents) {
            $filters = $_GET;
            $page = (int)($_GET['page'] ?? 1);
            $perPage = (int)($_GET['per_page'] ?? 20);
            unset($filters['page'], $filters['per_page']);
            return $incidents->getIncidents($filters, $page, $perPage);
        },
        'GET:/incidents/{id}' => fn($id) => $incidents->getIncident((int)$id),
        'POST:/incidents' => fn() => $incidents->createIncident($GLOBALS['input']),
        'PUT:/incidents/{id}' => fn($id) => $incidents->updateIncident((int)$id, $GLOBALS['input']),
        'POST:/incidents/{id}/assign' => fn($id) => $incidents->assignIncident(
            (int)$id,
            $GLOBALS['input']['analyst_id'],
            $GLOBALS['input']['tier'] ?? 'T1'
        ),
        'POST:/incidents/{id}/escalate' => fn($id) => $incidents->escalateIncident(
            (int)$id,
            $GLOBALS['input']['to_tier'],
            $GLOBALS['input']['reason']
        ),
        'GET:/incidents/{id}/timeline' => fn($id) => $incidents->getIncidentTimeline((int)$id),
        'GET:/incidents/{id}/tasks' => fn($id) => $incidents->getIncidentTasks((int)$id),
        'PUT:/incidents/{id}/tasks/{taskId}' => fn($id, $taskId) => $incidents->updateTask(
            (int)$taskId,
            $GLOBALS['input']
        ),
        
        // Playbooks
        'GET:/playbooks' => fn() => $db->fetchAll("SELECT * FROM playbooks WHERE status = 'active' ORDER BY name"),
        'GET:/playbooks/{id}' => function($id) use ($db) {
            $playbook = $db->fetch("SELECT * FROM playbooks WHERE id = ?", [$id]);
            if ($playbook) {
                $playbook['tasks'] = $db->fetchAll(
                    "SELECT * FROM playbook_tasks WHERE playbook_id = ? ORDER BY task_order",
                    [$id]
                );
            }
            return $playbook;
        },
        'POST:/playbooks' => function() use ($db) {
            $data = $GLOBALS['input'];
            $id = $db->insert('playbooks', [
                'name' => $data['name'],
                'slug' => preg_replace('/[^a-z0-9]+/', '-', strtolower($data['name'])),
                'description' => $data['description'] ?? null,
                'triggers' => $data['triggers'] ?? null,
                'target_outcome' => $data['target_outcome'] ?? null,
                'category' => $data['category'] ?? null,
                'status' => 'draft',
                'created_by' => $data['created_by'] ?? null,
            ]);
            
            if (!empty($data['tasks'])) {
                foreach ($data['tasks'] as $order => $task) {
                    $db->insert('playbook_tasks', [
                        'playbook_id' => $id,
                        'task_order' => $order,
                        'task_name' => $task['task_name'],
                        'task_details' => $task['task_details'] ?? null,
                        'responsible' => $task['responsible'] ?? null,
                        'phase' => $task['phase'],
                        'required_action' => $task['required_action'] ?? null,
                        'automation_possible' => $task['automation_possible'] ?? 0,
                        'sla_minutes' => $task['sla_minutes'] ?? null,
                    ]);
                }
            }
            
            return ['id' => $id];
        },
        'PUT:/playbooks/{id}' => function($id) use ($db) {
            $data = $GLOBALS['input'];
            $db->update('playbooks', [
                'name' => $data['name'],
                'description' => $data['description'] ?? null,
                'triggers' => $data['triggers'] ?? null,
                'target_outcome' => $data['target_outcome'] ?? null,
                'category' => $data['category'] ?? null,
                'status' => $data['status'] ?? 'draft',
            ], 'id = ?', [$id]);
            return ['updated' => true];
        },
        
        // Workflows
        'GET:/workflows' => fn() => $db->fetchAll("SELECT * FROM workflow_automations ORDER BY name"),
        'GET:/workflows/{id}' => fn($id) => $workflows->getWorkflow((int)$id),
        'POST:/workflows' => fn() => ['id' => $workflows->createWorkflow($GLOBALS['input'])],
        'PUT:/workflows/{id}' => function($id) use ($db) {
            $data = $GLOBALS['input'];
            $db->update('workflow_automations', [
                'name' => $data['name'],
                'description' => $data['description'] ?? null,
                'trigger_type' => $data['trigger_type'] ?? 'manual',
                'trigger_config' => json_encode($data['trigger_config'] ?? []),
                'nodes' => json_encode($data['nodes'] ?? []),
                'connections' => json_encode($data['connections'] ?? []),
                'variables' => json_encode($data['variables'] ?? []),
                'is_active' => $data['is_active'] ?? 0,
            ], 'id = ?', [$id]);
            return ['updated' => true];
        },
        'POST:/workflows/{id}/execute' => fn($id) => $workflows->executeWorkflow(
            (int)$id,
            $GLOBALS['input']['data'] ?? [],
            $GLOBALS['input']['incident_id'] ?? null
        ),
        'GET:/workflows/{id}/executions' => fn($id) => $db->fetchAll(
            "SELECT * FROM workflow_executions WHERE workflow_id = ? ORDER BY created_at DESC LIMIT 50",
            [$id]
        ),
        
        // Integrations
        'GET:/integrations' => fn() => $integrations->getActiveIntegrations(),
        'GET:/integrations/{id}' => fn($id) => $integrations->getIntegration((int)$id),
        'POST:/integrations' => fn() => ['id' => $integrations->registerIntegration($GLOBALS['input'])],
        'POST:/integrations/{id}/test' => fn($id) => $integrations->testIntegration((int)$id),
        'POST:/integrations/{id}/request' => fn($id) => $integrations->apiRequest(
            (int)$id,
            $GLOBALS['input']['endpoint'],
            $GLOBALS['input']['method'] ?? 'GET',
            $GLOBALS['input']['data'] ?? []
        ),
        
        // Threat Intelligence
        'GET:/threat-intel' => fn() => $db->fetchAll(
            "SELECT * FROM threat_intel WHERE is_active = 1 ORDER BY last_seen DESC LIMIT 100"
        ),
        'POST:/threat-intel/lookup' => fn() => $integrations->lookupIoc(
            $GLOBALS['input']['type'],
            $GLOBALS['input']['value']
        ),
        'POST:/threat-intel' => function() use ($db) {
            $data = $GLOBALS['input'];
            return ['id' => $db->insert('threat_intel', [
                'ioc_type' => $data['ioc_type'],
                'ioc_value' => $data['ioc_value'],
                'threat_type' => $data['threat_type'] ?? null,
                'confidence' => $data['confidence'] ?? 'medium',
                'severity' => $data['severity'] ?? 'medium',
                'source' => $data['source'] ?? 'manual',
                'tags' => !empty($data['tags']) ? json_encode($data['tags']) : null,
            ])];
        },
        
        // Assets
        'GET:/assets' => fn() => $db->fetchAll("SELECT * FROM assets ORDER BY hostname"),
        'GET:/assets/{id}' => fn($id) => $db->fetch("SELECT * FROM assets WHERE id = ?", [$id]),
        'POST:/assets' => function() use ($db) {
            $data = $GLOBALS['input'];
            return ['id' => $db->insert('assets', [
                'asset_id' => $data['asset_id'],
                'hostname' => $data['hostname'] ?? null,
                'ip_address' => $data['ip_address'] ?? null,
                'asset_type' => $data['asset_type'],
                'criticality' => $data['criticality'] ?? 'medium',
                'owner' => $data['owner'] ?? null,
                'department' => $data['department'] ?? null,
            ])];
        },
        
        // Users
        'GET:/users' => fn() => $db->fetchAll("SELECT id, username, email, full_name, role, is_active FROM users"),
        'GET:/users/{id}' => fn($id) => $db->fetch(
            "SELECT id, username, email, full_name, role, is_active, last_login FROM users WHERE id = ?",
            [$id]
        ),
        
        // KPIs
        'GET:/kpis' => fn() => $db->fetchAll("SELECT * FROM kpi_definitions WHERE is_active = 1"),
        'GET:/kpis/values' => function() use ($db) {
            $from = $_GET['from'] ?? date('Y-m-01');
            $to = $_GET['to'] ?? date('Y-m-d');
            return $db->fetchAll(
                "SELECT kv.*, kd.name, kd.unit FROM kpi_values kv 
                 JOIN kpi_definitions kd ON kv.kpi_id = kd.id 
                 WHERE kv.period_start >= ? AND kv.period_end <= ?",
                [$from, $to]
            );
        },
        
        // RACI Matrix
        'GET:/raci' => fn() => $db->fetchAll("SELECT * FROM raci_matrix ORDER BY category, activity"),
        
        // Detection Scenarios
        'GET:/scenarios' => fn() => $db->fetchAll("SELECT * FROM detection_scenarios WHERE is_active = 1 ORDER BY name"),
        'POST:/scenarios' => function() use ($db) {
            $data = $GLOBALS['input'];
            return ['id' => $db->insert('detection_scenarios', [
                'name' => $data['name'],
                'description' => $data['description'] ?? null,
                'category' => $data['category'] ?? null,
                'mitre_tactics' => !empty($data['mitre_tactics']) ? json_encode($data['mitre_tactics']) : null,
                'severity_default' => $data['severity_default'] ?? 'medium',
                'siem_query' => $data['siem_query'] ?? null,
            ])];
        },
        
        // Notifications
        'GET:/notifications' => function() use ($db) {
            $userId = $_GET['user_id'] ?? 1; // In production, get from session
            return $db->fetchAll(
                "SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 50",
                [$userId]
            );
        },
        'PUT:/notifications/{id}/read' => function($id) use ($db) {
            $db->update('notifications', ['is_read' => 1], 'id = ?', [$id]);
            return ['updated' => true];
        },
    ];

    // Find matching route
    $response = null;
    foreach ($routes as $route => $handler) {
        list($routeMethod, $routePath) = explode(':', $route, 2);
        
        if ($routeMethod !== $method) continue;
        
        $pattern = preg_replace('/\{(\w+)\}/', '([^/]+)', $routePath);
        if (preg_match("#^{$pattern}$#", $uri, $matches)) {
            array_shift($matches);
            $response = $handler(...$matches);
            break;
        }
    }

    if ($response === null) {
        http_response_code(404);
        echo json_encode(['error' => 'Not Found', 'uri' => $uri]);
    } else {
        echo json_encode($response);
    }

} catch (\Exception $e) {
    http_response_code(500);
    echo json_encode([
        'error' => $e->getMessage(),
        'trace' => $GLOBALS['config']['app']['debug'] ?? false ? $e->getTraceAsString() : null,
    ]);
}
