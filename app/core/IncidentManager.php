<?php
/**
 * Incident Manager
 * Handles incident lifecycle, playbook execution, and SLA tracking
 */

namespace App\Core;

class IncidentManager
{
    private Database $db;
    private WorkflowEngine $workflow;
    private array $config;

    public function __construct()
    {
        $this->db = Database::getInstance();
        $this->workflow = new WorkflowEngine();
        $this->config = require dirname(__DIR__) . '/config/config.php';
    }

    /**
     * Create a new incident
     */
    public function createIncident(array $data): array
    {
        $incidentNumber = $this->generateIncidentNumber();

        $incidentId = $this->db->insert('incidents', [
            'incident_number' => $incidentNumber,
            'title' => $data['title'],
            'description' => $data['description'] ?? null,
            'category' => $data['category'],
            'subcategory' => $data['subcategory'] ?? null,
            'severity' => $data['severity'] ?? 'medium',
            'status' => 'new',
            'source' => $data['source'] ?? 'manual',
            'source_reference' => $data['source_reference'] ?? null,
            'detection_time' => $data['detection_time'] ?? date('Y-m-d H:i:s'),
            'alert_time' => date('Y-m-d H:i:s'),
            'iocs' => !empty($data['iocs']) ? json_encode($data['iocs']) : null,
            'affected_assets' => !empty($data['affected_assets']) ? json_encode($data['affected_assets']) : null,
            'affected_users' => !empty($data['affected_users']) ? json_encode($data['affected_users']) : null,
            'created_by' => $data['created_by'] ?? null,
        ]);

        $this->addTimelineEvent($incidentId, 'created', [
            'created_by' => $data['created_by'],
            'source' => $data['source'] ?? 'manual',
        ], 'Incident created');

        $this->autoAssignPlaybook($incidentId, $data['category'], $data['subcategory'] ?? null);
        $this->triggerEventWorkflows($incidentId, 'incident_created');

        return ['id' => $incidentId, 'incident_number' => $incidentNumber];
    }

    private function generateIncidentNumber(): string
    {
        $date = date('Ymd');
        $count = $this->db->fetch(
            "SELECT COUNT(*) as count FROM incidents WHERE DATE(created_at) = CURDATE()"
        )['count'] + 1;
        return sprintf('INC-%s-%04d', $date, $count);
    }

    public function getIncident(int $id): ?array
    {
        $incident = $this->db->fetch("SELECT * FROM incidents WHERE id = ?", [$id]);
        if ($incident) {
            $incident['iocs'] = json_decode($incident['iocs'] ?? '[]', true);
            $incident['affected_assets'] = json_decode($incident['affected_assets'] ?? '[]', true);
            $incident['affected_users'] = json_decode($incident['affected_users'] ?? '[]', true);
            $incident['enrichment_data'] = json_decode($incident['enrichment_data'] ?? '{}', true);
            $incident['tasks'] = $this->getIncidentTasks($id);
            $incident['timeline'] = $this->getIncidentTimeline($id);
            $incident['sla_status'] = $this->calculateSlaStatus($incident);
        }
        return $incident;
    }

    public function updateIncident(int $id, array $data, ?int $userId = null): bool
    {
        $current = $this->getIncident($id);
        if (!$current) return false;

        $updateData = [];
        $changes = [];

        $fields = ['title', 'description', 'category', 'subcategory', 'severity', 'status', 'assigned_to', 'assigned_tier', 'playbook_id', 'root_cause', 'lessons_learned'];

        foreach ($fields as $field) {
            if (isset($data[$field]) && $data[$field] !== $current[$field]) {
                $updateData[$field] = $data[$field];
                $changes[$field] = ['from' => $current[$field], 'to' => $data[$field]];
            }
        }

        if (!empty($data['status'])) {
            switch ($data['status']) {
                case 'assigned':
                case 'in_progress':
                    if (empty($current['acknowledgment_time'])) {
                        $updateData['acknowledgment_time'] = date('Y-m-d H:i:s');
                    }
                    break;
                case 'contained':
                    if (empty($current['containment_time'])) {
                        $updateData['containment_time'] = date('Y-m-d H:i:s');
                    }
                    break;
                case 'recovered':
                    if (empty($current['resolution_time'])) {
                        $updateData['resolution_time'] = date('Y-m-d H:i:s');
                    }
                    break;
                case 'closed':
                case 'false_positive':
                    if (empty($current['closure_time'])) {
                        $updateData['closure_time'] = date('Y-m-d H:i:s');
                    }
                    break;
            }
        }

        if (!empty($data['enrichment_data'])) {
            $existing = $current['enrichment_data'] ?? [];
            $updateData['enrichment_data'] = json_encode(array_merge($existing, $data['enrichment_data']));
        }

        if (empty($updateData)) return true;

        $this->db->update('incidents', $updateData, 'id = ?', [$id]);
        $eventType = isset($changes['status']) ? 'status_change' : 'updated';
        $this->addTimelineEvent($id, $eventType, $changes, null, $userId);
        $this->checkSlaBreach($id);

        if (isset($changes['status'])) {
            $this->triggerEventWorkflows($id, 'status_' . $data['status']);
        }

        return true;
    }

    public function assignIncident(int $id, int $analystId, string $tier = 'T1', ?int $assignedBy = null): bool
    {
        $this->db->update('incidents', [
            'assigned_to' => $analystId,
            'assigned_tier' => $tier,
            'status' => 'assigned',
            'acknowledgment_time' => date('Y-m-d H:i:s'),
        ], 'id = ?', [$id]);

        $this->addTimelineEvent($id, 'assigned', [
            'analyst_id' => $analystId,
            'tier' => $tier,
            'assigned_by' => $assignedBy,
        ], "Assigned to analyst (Tier $tier)", $assignedBy);

        $this->db->insert('notifications', [
            'user_id' => $analystId,
            'type' => 'incident',
            'title' => 'New Incident Assigned',
            'message' => "Incident #$id has been assigned to you",
            'link' => "/incidents/$id",
        ]);

        return true;
    }

    public function escalateIncident(int $id, string $toTier, string $reason, ?int $userId = null): bool
    {
        $incident = $this->getIncident($id);
        if (!$incident) return false;

        $this->db->update('incidents', [
            'assigned_tier' => $toTier,
            'assigned_to' => null,
            'status' => 'assigned',
        ], 'id = ?', [$id]);

        $this->addTimelineEvent($id, 'escalated', [
            'from_tier' => $incident['assigned_tier'],
            'to_tier' => $toTier,
            'reason' => $reason,
        ], "Escalated to $toTier: $reason", $userId);

        $this->triggerEventWorkflows($id, 'incident_escalated');
        return true;
    }

    private function autoAssignPlaybook(int $incidentId, string $category, ?string $subcategory): void
    {
        $playbook = $this->db->fetch(
            "SELECT id FROM playbooks WHERE status = 'active' AND category = ? LIMIT 1",
            [$category]
        );

        if ($playbook) {
            $this->db->update('incidents', ['playbook_id' => $playbook['id']], 'id = ?', [$incidentId]);
            $this->initializePlaybookTasks($incidentId, $playbook['id']);
        }
    }

    public function initializePlaybookTasks(int $incidentId, int $playbookId): void
    {
        $tasks = $this->db->fetchAll(
            "SELECT * FROM playbook_tasks WHERE playbook_id = ? ORDER BY task_order",
            [$playbookId]
        );

        foreach ($tasks as $task) {
            $this->db->insert('incident_tasks', [
                'incident_id' => $incidentId,
                'playbook_task_id' => $task['id'],
                'task_name' => $task['task_name'],
                'task_details' => $task['task_details'],
                'status' => 'pending',
            ]);
        }

        $this->addTimelineEvent($incidentId, 'updated', [
            'playbook_id' => $playbookId,
            'tasks_created' => count($tasks),
        ], 'Playbook tasks initialized');
    }

    public function updateTask(int $taskId, array $data, ?int $userId = null): bool
    {
        $task = $this->db->fetch("SELECT * FROM incident_tasks WHERE id = ?", [$taskId]);
        if (!$task) return false;

        $updateData = [];
        
        if (isset($data['status'])) {
            $updateData['status'] = $data['status'];
            if ($data['status'] === 'in_progress' && empty($task['started_at'])) {
                $updateData['started_at'] = date('Y-m-d H:i:s');
            }
            if (in_array($data['status'], ['completed', 'skipped', 'failed'])) {
                $updateData['completed_at'] = date('Y-m-d H:i:s');
            }
        }

        if (isset($data['notes'])) $updateData['notes'] = $data['notes'];
        if (isset($data['assigned_to'])) $updateData['assigned_to'] = $data['assigned_to'];
        if (isset($data['evidence'])) $updateData['evidence'] = json_encode($data['evidence']);

        $this->db->update('incident_tasks', $updateData, 'id = ?', [$taskId]);

        $this->addTimelineEvent($task['incident_id'], 'updated', [
            'task_id' => $taskId,
            'task_name' => $task['task_name'],
            'changes' => $data,
        ], "Task '{$task['task_name']}' updated", $userId);

        if ($data['status'] === 'in_progress') {
            $this->executeTaskAutomation($task);
        }

        return true;
    }

    private function executeTaskAutomation(array $task): void
    {
        $playbookTask = $this->db->fetch(
            "SELECT * FROM playbook_tasks WHERE id = ?",
            [$task['playbook_task_id']]
        );

        if ($playbookTask && $playbookTask['automation_possible'] && !empty($playbookTask['automation_config'])) {
            $config = json_decode($playbookTask['automation_config'], true);
            if (!empty($config['workflow_id'])) {
                $result = $this->workflow->executeWorkflow(
                    $config['workflow_id'],
                    ['incident_id' => $task['incident_id'], 'task_id' => $task['id']],
                    $task['incident_id']
                );
                $this->db->update('incident_tasks', [
                    'automation_result' => json_encode($result),
                ], 'id = ?', [$task['id']]);
            }
        }
    }

    public function getIncidentTasks(int $incidentId): array
    {
        return $this->db->fetchAll(
            "SELECT it.*, pt.phase, pt.sla_minutes, pt.automation_possible
             FROM incident_tasks it
             LEFT JOIN playbook_tasks pt ON it.playbook_task_id = pt.id
             WHERE it.incident_id = ?
             ORDER BY pt.task_order",
            [$incidentId]
        );
    }

    public function addTimelineEvent(int $incidentId, string $eventType, array $eventData, ?string $description = null, ?int $userId = null): int
    {
        return $this->db->insert('incident_timeline', [
            'incident_id' => $incidentId,
            'event_type' => $eventType,
            'event_data' => json_encode($eventData),
            'description' => $description,
            'user_id' => $userId,
        ]);
    }

    public function getIncidentTimeline(int $incidentId): array
    {
        return $this->db->fetchAll(
            "SELECT it.*, u.full_name as user_name
             FROM incident_timeline it
             LEFT JOIN users u ON it.user_id = u.id
             WHERE it.incident_id = ?
             ORDER BY it.created_at DESC",
            [$incidentId]
        );
    }

    public function calculateSlaStatus(array $incident): array
    {
        $severity = $incident['severity'];
        $slaConfig = $this->config['sla'][$severity] ?? $this->config['sla']['medium'];
        $now = time();
        $alertTime = strtotime($incident['alert_time']);

        $status = [
            'acknowledgment' => $this->getSlaMetric($incident['acknowledgment_time'], $alertTime, $slaConfig['acknowledgment'], $now),
            'containment' => $this->getSlaMetric($incident['containment_time'], $alertTime, $slaConfig['containment'], $now),
            'resolution' => $this->getSlaMetric($incident['resolution_time'], $alertTime, $slaConfig['resolution'], $now),
        ];

        $status['overall'] = $this->calculateOverallSla($status);
        return $status;
    }

    private function getSlaMetric(?string $completedAt, int $startTime, int $targetMinutes, int $now): array
    {
        $targetSeconds = $targetMinutes * 60;
        $deadline = $startTime + $targetSeconds;

        if ($completedAt) {
            $completedTime = strtotime($completedAt);
            $elapsed = $completedTime - $startTime;
            return [
                'status' => $elapsed <= $targetSeconds ? 'met' : 'breached',
                'elapsed_minutes' => round($elapsed / 60, 1),
                'target_minutes' => $targetMinutes,
            ];
        }

        $elapsed = $now - $startTime;
        $remaining = $deadline - $now;

        if ($remaining < 0) {
            return [
                'status' => 'breached',
                'elapsed_minutes' => round($elapsed / 60, 1),
                'target_minutes' => $targetMinutes,
                'overdue_minutes' => round(abs($remaining) / 60, 1),
            ];
        }

        return [
            'status' => $elapsed > ($targetSeconds * 0.75) ? 'warning' : 'on_track',
            'elapsed_minutes' => round($elapsed / 60, 1),
            'target_minutes' => $targetMinutes,
            'remaining_minutes' => round($remaining / 60, 1),
        ];
    }

    private function calculateOverallSla(array $metrics): string
    {
        foreach ($metrics as $m) if ($m['status'] === 'breached') return 'breached';
        foreach ($metrics as $m) if ($m['status'] === 'warning') return 'warning';
        return 'on_track';
    }

    private function checkSlaBreach(int $incidentId): void
    {
        $incident = $this->db->fetch("SELECT * FROM incidents WHERE id = ?", [$incidentId]);
        if (!$incident) return;

        $incident['iocs'] = [];
        $incident['affected_assets'] = [];
        $incident['affected_users'] = [];
        $incident['enrichment_data'] = [];

        $slaStatus = $this->calculateSlaStatus($incident);

        if ($slaStatus['overall'] === 'breached' && !$incident['sla_breach']) {
            $this->db->update('incidents', ['sla_breach' => 1], 'id = ?', [$incidentId]);
            $this->addTimelineEvent($incidentId, 'escalated', ['reason' => 'SLA breach'], 'SLA breach detected');
            $this->triggerEventWorkflows($incidentId, 'sla_breach');
        }
    }

    private function triggerEventWorkflows(int $incidentId, string $eventType): void
    {
        $workflows = $this->db->fetchAll(
            "SELECT * FROM workflow_automations WHERE is_active = 1 AND trigger_type = 'event' AND JSON_EXTRACT(trigger_config, '$.event') = ?",
            [$eventType]
        );

        foreach ($workflows as $wf) {
            $this->workflow->executeWorkflow($wf['id'], [], $incidentId);
        }
    }

    public function getIncidents(array $filters = [], int $page = 1, int $perPage = 20): array
    {
        $sql = "SELECT i.*, u.full_name as assigned_name, p.name as playbook_name FROM incidents i LEFT JOIN users u ON i.assigned_to = u.id LEFT JOIN playbooks p ON i.playbook_id = p.id WHERE 1=1";
        $params = [];

        if (!empty($filters['status'])) { $sql .= " AND i.status = ?"; $params[] = $filters['status']; }
        if (!empty($filters['severity'])) { $sql .= " AND i.severity = ?"; $params[] = $filters['severity']; }
        if (!empty($filters['category'])) { $sql .= " AND i.category = ?"; $params[] = $filters['category']; }
        if (!empty($filters['assigned_to'])) { $sql .= " AND i.assigned_to = ?"; $params[] = $filters['assigned_to']; }
        if (!empty($filters['search'])) {
            $sql .= " AND (i.title LIKE ? OR i.incident_number LIKE ?)";
            $params = array_merge($params, ['%'.$filters['search'].'%', '%'.$filters['search'].'%']);
        }

        $countSql = preg_replace('/SELECT .* FROM/', 'SELECT COUNT(*) as total FROM', $sql);
        $total = $this->db->fetch($countSql, $params)['total'];

        $sql .= " ORDER BY i.created_at DESC LIMIT ? OFFSET ?";
        $params[] = $perPage;
        $params[] = ($page - 1) * $perPage;

        return [
            'data' => $this->db->fetchAll($sql, $params),
            'total' => $total,
            'page' => $page,
            'per_page' => $perPage,
            'total_pages' => ceil($total / $perPage),
        ];
    }

    public function getDashboardStats(): array
    {
        return [
            'by_severity' => $this->db->fetchAll("SELECT severity, COUNT(*) as count FROM incidents WHERE status NOT IN ('closed', 'false_positive') GROUP BY severity"),
            'by_status' => $this->db->fetchAll("SELECT status, COUNT(*) as count FROM incidents GROUP BY status"),
            'by_category' => $this->db->fetchAll("SELECT category, COUNT(*) as count FROM incidents WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY) GROUP BY category ORDER BY count DESC LIMIT 10"),
            'sla' => $this->db->fetch("SELECT COUNT(*) as total, SUM(CASE WHEN sla_breach = 0 THEN 1 ELSE 0 END) as compliant, SUM(CASE WHEN sla_breach = 1 THEN 1 ELSE 0 END) as breached FROM incidents WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)"),
            'metrics' => $this->db->fetch("SELECT AVG(TIMESTAMPDIFF(MINUTE, detection_time, alert_time)) as mttd, AVG(TIMESTAMPDIFF(MINUTE, alert_time, acknowledgment_time)) as mttr, AVG(TIMESTAMPDIFF(MINUTE, alert_time, containment_time)) as mttc FROM incidents WHERE closure_time IS NOT NULL AND created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)"),
            'trend' => $this->db->fetchAll("SELECT DATE(created_at) as date, COUNT(*) as count FROM incidents WHERE created_at >= DATE_SUB(NOW(), INTERVAL 7 DAY) GROUP BY DATE(created_at) ORDER BY date"),
        ];
    }
}
