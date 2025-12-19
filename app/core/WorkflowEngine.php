<?php
/**
 * Workflow Engine
 * n8n-like workflow automation for SOC operations
 */

namespace App\Core;

class WorkflowEngine
{
    private Database $db;
    private IntegrationEngine $integrations;
    private array $config;
    private array $executionContext = [];

    public function __construct()
    {
        $this->db = Database::getInstance();
        $this->integrations = new IntegrationEngine();
        $this->config = require dirname(__DIR__) . '/config/config.php';
    }

    /**
     * Create a new workflow
     */
    public function createWorkflow(array $data): int
    {
        return $this->db->insert('workflow_automations', [
            'name' => $data['name'],
            'description' => $data['description'] ?? null,
            'trigger_type' => $data['trigger_type'] ?? 'manual',
            'trigger_config' => json_encode($data['trigger_config'] ?? []),
            'nodes' => json_encode($data['nodes'] ?? []),
            'connections' => json_encode($data['connections'] ?? []),
            'variables' => json_encode($data['variables'] ?? []),
            'is_active' => $data['is_active'] ?? 0,
            'created_by' => $data['created_by'] ?? null,
        ]);
    }

    /**
     * Get workflow by ID
     */
    public function getWorkflow(int $id): ?array
    {
        $workflow = $this->db->fetch("SELECT * FROM workflow_automations WHERE id = ?", [$id]);
        if ($workflow) {
            $workflow['nodes'] = json_decode($workflow['nodes'], true);
            $workflow['connections'] = json_decode($workflow['connections'], true);
            $workflow['variables'] = json_decode($workflow['variables'], true);
            $workflow['trigger_config'] = json_decode($workflow['trigger_config'], true);
        }
        return $workflow;
    }

    /**
     * Execute a workflow
     */
    public function executeWorkflow(int $workflowId, array $initialData = [], ?int $incidentId = null, ?int $userId = null): array
    {
        $workflow = $this->getWorkflow($workflowId);
        if (!$workflow) {
            throw new \Exception("Workflow not found");
        }

        // Create execution record
        $executionId = $this->db->insert('workflow_executions', [
            'workflow_id' => $workflowId,
            'incident_id' => $incidentId,
            'status' => 'running',
            'started_at' => date('Y-m-d H:i:s'),
            'triggered_by' => $userId,
        ]);

        // Initialize execution context
        $this->executionContext = [
            'workflow_id' => $workflowId,
            'execution_id' => $executionId,
            'incident_id' => $incidentId,
            'variables' => array_merge($workflow['variables'] ?? [], $initialData),
            'node_outputs' => [],
            'errors' => [],
        ];

        try {
            // Find and execute the trigger node first
            $triggerNode = $this->findTriggerNode($workflow['nodes']);
            if ($triggerNode) {
                $this->executeNode($triggerNode, $workflow['nodes'], $workflow['connections']);
            }

            // Mark execution as completed
            $this->db->update('workflow_executions', [
                'status' => 'completed',
                'completed_at' => date('Y-m-d H:i:s'),
                'execution_data' => json_encode($this->executionContext),
            ], 'id = ?', [$executionId]);

            // Update workflow run count
            $this->db->query(
                "UPDATE workflow_automations SET run_count = run_count + 1, last_run = NOW() WHERE id = ?",
                [$workflowId]
            );

            return [
                'success' => true,
                'execution_id' => $executionId,
                'outputs' => $this->executionContext['node_outputs'],
            ];

        } catch (\Exception $e) {
            $this->db->update('workflow_executions', [
                'status' => 'failed',
                'completed_at' => date('Y-m-d H:i:s'),
                'error_message' => $e->getMessage(),
                'execution_data' => json_encode($this->executionContext),
            ], 'id = ?', [$executionId]);

            return [
                'success' => false,
                'execution_id' => $executionId,
                'error' => $e->getMessage(),
            ];
        }
    }

    /**
     * Find the trigger node in the workflow
     */
    private function findTriggerNode(array $nodes): ?array
    {
        foreach ($nodes as $node) {
            if (in_array($node['type'], ['webhook', 'schedule', 'siem_alert', 'manual'])) {
                return $node;
            }
        }
        return null;
    }

    /**
     * Execute a single node
     */
    private function executeNode(array $node, array $allNodes, array $connections): mixed
    {
        $nodeId = $node['id'];
        
        // Skip if already executed
        if (isset($this->executionContext['node_outputs'][$nodeId])) {
            return $this->executionContext['node_outputs'][$nodeId];
        }

        // Get input data from connected nodes
        $inputData = $this->getNodeInputData($nodeId, $connections);
        
        // Merge with variables
        $data = array_merge($this->executionContext['variables'], $inputData);

        // Execute based on node type
        $output = match ($node['type']) {
            // Triggers
            'webhook', 'manual', 'siem_alert', 'schedule' => $data,
            
            // Actions
            'http_request' => $this->executeHttpRequest($node, $data),
            'api_call' => $this->executeApiCall($node, $data),
            'send_email' => $this->executeSendEmail($node, $data),
            'create_ticket' => $this->executeCreateTicket($node, $data),
            'update_incident' => $this->executeUpdateIncident($node, $data),
            'block_ip' => $this->executeBlockIp($node, $data),
            'isolate_host' => $this->executeIsolateHost($node, $data),
            'lookup_ioc' => $this->executeLookupIoc($node, $data),
            'enrich_data' => $this->executeEnrichData($node, $data),
            'notify_team' => $this->executeNotifyTeam($node, $data),
            
            // Logic
            'if_else' => $this->executeIfElse($node, $data, $allNodes, $connections),
            'switch' => $this->executeSwitch($node, $data, $allNodes, $connections),
            'loop' => $this->executeLoop($node, $data, $allNodes, $connections),
            'wait' => $this->executeWait($node, $data),
            'merge' => $this->executeMerge($node, $data),
            'split' => $this->executeSplit($node, $data),
            
            // Data
            'set_variable' => $this->executeSetVariable($node, $data),
            'json_parse' => $this->executeJsonParse($node, $data),
            'transform' => $this->executeTransform($node, $data),
            'aggregate' => $this->executeAggregate($node, $data),
            
            default => $data,
        };

        // Store output
        $this->executionContext['node_outputs'][$nodeId] = $output;

        // Execute next nodes
        $this->executeNextNodes($nodeId, $allNodes, $connections);

        return $output;
    }

    /**
     * Get input data from connected predecessor nodes
     */
    private function getNodeInputData(string $nodeId, array $connections): array
    {
        $inputData = [];
        
        foreach ($connections as $connection) {
            if ($connection['target'] === $nodeId) {
                $sourceOutput = $this->executionContext['node_outputs'][$connection['source']] ?? [];
                $inputData = array_merge($inputData, is_array($sourceOutput) ? $sourceOutput : ['value' => $sourceOutput]);
            }
        }

        return $inputData;
    }

    /**
     * Execute next nodes in the workflow
     */
    private function executeNextNodes(string $currentNodeId, array $allNodes, array $connections): void
    {
        foreach ($connections as $connection) {
            if ($connection['source'] === $currentNodeId) {
                $nextNode = $this->findNodeById($connection['target'], $allNodes);
                if ($nextNode) {
                    $this->executeNode($nextNode, $allNodes, $connections);
                }
            }
        }
    }

    /**
     * Find node by ID
     */
    private function findNodeById(string $id, array $nodes): ?array
    {
        foreach ($nodes as $node) {
            if ($node['id'] === $id) {
                return $node;
            }
        }
        return null;
    }

    // ================== Node Executors ==================

    private function executeHttpRequest(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $url = $this->replaceVariables($config['url'] ?? '', $data);
        $method = $config['method'] ?? 'GET';
        $headers = $config['headers'] ?? [];
        $body = $config['body'] ?? [];

        $ch = curl_init($url);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_POSTFIELDS => json_encode($this->replaceVariablesInArray($body, $data)),
        ]);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        curl_close($ch);

        return [
            'status_code' => $httpCode,
            'body' => json_decode($response, true) ?? $response,
        ];
    }

    private function executeApiCall(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $integrationId = $config['integration_id'];
        $endpoint = $this->replaceVariables($config['endpoint'] ?? '', $data);
        $method = $config['method'] ?? 'GET';
        $params = $this->replaceVariablesInArray($config['params'] ?? [], $data);

        return $this->integrations->apiRequest($integrationId, $endpoint, $method, $params);
    }

    private function executeSendEmail(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        // In production, implement actual email sending
        return [
            'sent' => true,
            'to' => $this->replaceVariables($config['to'] ?? '', $data),
            'subject' => $this->replaceVariables($config['subject'] ?? '', $data),
        ];
    }

    private function executeCreateTicket(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        
        $incidentId = $this->db->insert('incidents', [
            'incident_number' => 'INC-' . date('Ymd') . '-' . str_pad(rand(1, 9999), 4, '0', STR_PAD_LEFT),
            'title' => $this->replaceVariables($config['title'] ?? 'New Incident', $data),
            'description' => $this->replaceVariables($config['description'] ?? '', $data),
            'category' => $config['category'] ?? 'Other',
            'severity' => $config['severity'] ?? 'medium',
            'status' => 'new',
            'source' => 'workflow',
        ]);

        return ['incident_id' => $incidentId];
    }

    private function executeUpdateIncident(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $incidentId = $this->executionContext['incident_id'] ?? $config['incident_id'] ?? null;
        
        if (!$incidentId) {
            throw new \Exception("No incident ID available for update");
        }

        $updateData = [];
        if (!empty($config['status'])) {
            $updateData['status'] = $config['status'];
        }
        if (!empty($config['severity'])) {
            $updateData['severity'] = $config['severity'];
        }
        if (!empty($config['enrichment_data'])) {
            $updateData['enrichment_data'] = json_encode($this->replaceVariablesInArray($config['enrichment_data'], $data));
        }

        $this->db->update('incidents', $updateData, 'id = ?', [$incidentId]);

        return ['updated' => true, 'incident_id' => $incidentId];
    }

    private function executeBlockIp(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $integrationId = $config['firewall_integration_id'];
        $ip = $this->replaceVariables($config['ip'] ?? '', $data);
        $reason = $this->replaceVariables($config['reason'] ?? 'Blocked by SOC workflow', $data);

        return $this->integrations->blockIp($integrationId, $ip, $reason);
    }

    private function executeIsolateHost(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $integrationId = $config['edr_integration_id'];
        $hostId = $this->replaceVariables($config['host_id'] ?? '', $data);

        return $this->integrations->isolateHost($integrationId, $hostId);
    }

    private function executeLookupIoc(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $iocType = $config['ioc_type'] ?? 'ip';
        $iocValue = $this->replaceVariables($config['ioc_value'] ?? '', $data);

        return $this->integrations->lookupIoc($iocType, $iocValue);
    }

    private function executeEnrichData(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $enrichmentType = $config['type'] ?? 'ip';
        $value = $this->replaceVariables($config['value'] ?? '', $data);

        $enrichment = [];

        // Perform various enrichments
        switch ($enrichmentType) {
            case 'ip':
                $enrichment = [
                    'geo' => $this->geoLookup($value),
                    'reputation' => $this->integrations->lookupIoc('ip', $value),
                ];
                break;
            case 'domain':
                $enrichment = [
                    'whois' => [], // Implement WHOIS lookup
                    'reputation' => $this->integrations->lookupIoc('domain', $value),
                ];
                break;
            case 'hash':
                $enrichment = [
                    'reputation' => $this->integrations->lookupIoc('hash_sha256', $value),
                ];
                break;
        }

        return $enrichment;
    }

    private function executeNotifyTeam(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $channel = $config['channel'] ?? 'email';
        $message = $this->replaceVariables($config['message'] ?? '', $data);
        $recipients = $config['recipients'] ?? [];

        // Create notifications in database
        foreach ($recipients as $userId) {
            $this->db->insert('notifications', [
                'user_id' => $userId,
                'type' => 'incident',
                'title' => $config['title'] ?? 'Workflow Notification',
                'message' => $message,
                'link' => $config['link'] ?? null,
            ]);
        }

        return ['notified' => count($recipients), 'channel' => $channel];
    }

    private function executeIfElse(array $node, array $data, array $allNodes, array $connections): mixed
    {
        $config = $node['config'] ?? [];
        $condition = $this->evaluateCondition($config['condition'] ?? [], $data);

        $outputBranch = $condition ? 'true' : 'false';
        
        // Find and execute the appropriate branch
        foreach ($connections as $connection) {
            if ($connection['source'] === $node['id'] && $connection['sourceHandle'] === $outputBranch) {
                $nextNode = $this->findNodeById($connection['target'], $allNodes);
                if ($nextNode) {
                    return $this->executeNode($nextNode, $allNodes, $connections);
                }
            }
        }

        return ['branch' => $outputBranch];
    }

    private function executeSwitch(array $node, array $data, array $allNodes, array $connections): mixed
    {
        $config = $node['config'] ?? [];
        $value = $this->replaceVariables($config['value'] ?? '', $data);
        $cases = $config['cases'] ?? [];

        $matchedCase = 'default';
        foreach ($cases as $caseName => $caseValue) {
            if ($value == $caseValue) {
                $matchedCase = $caseName;
                break;
            }
        }

        // Execute matched branch
        foreach ($connections as $connection) {
            if ($connection['source'] === $node['id'] && $connection['sourceHandle'] === $matchedCase) {
                $nextNode = $this->findNodeById($connection['target'], $allNodes);
                if ($nextNode) {
                    return $this->executeNode($nextNode, $allNodes, $connections);
                }
            }
        }

        return ['case' => $matchedCase];
    }

    private function executeLoop(array $node, array $data, array $allNodes, array $connections): array
    {
        $config = $node['config'] ?? [];
        $items = $data[$config['items_key'] ?? 'items'] ?? [];
        $results = [];

        foreach ($items as $index => $item) {
            $loopData = array_merge($data, ['item' => $item, 'index' => $index]);
            
            // Execute loop body nodes
            foreach ($connections as $connection) {
                if ($connection['source'] === $node['id'] && $connection['sourceHandle'] === 'loop') {
                    $bodyNode = $this->findNodeById($connection['target'], $allNodes);
                    if ($bodyNode) {
                        $results[] = $this->executeNode($bodyNode, $allNodes, $connections);
                    }
                }
            }
        }

        return ['results' => $results, 'count' => count($items)];
    }

    private function executeWait(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $seconds = $config['seconds'] ?? 1;
        sleep(min($seconds, 60)); // Max 60 seconds wait
        return ['waited' => $seconds];
    }

    private function executeMerge(array $node, array $data): array
    {
        // Merge all input data
        return $data;
    }

    private function executeSplit(array $node, array $data): array
    {
        // Split data for parallel processing
        return $data;
    }

    private function executeSetVariable(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $varName = $config['name'] ?? 'var';
        $value = $this->replaceVariables($config['value'] ?? '', $data);

        $this->executionContext['variables'][$varName] = $value;

        return [$varName => $value];
    }

    private function executeJsonParse(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $input = $data[$config['input_key'] ?? 'body'] ?? '';
        
        if (is_string($input)) {
            return json_decode($input, true) ?? [];
        }
        return $input;
    }

    private function executeTransform(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $mappings = $config['mappings'] ?? [];
        $result = [];

        foreach ($mappings as $target => $source) {
            $result[$target] = $this->getNestedValue($data, $source);
        }

        return $result;
    }

    private function executeAggregate(array $node, array $data): array
    {
        $config = $node['config'] ?? [];
        $items = $data[$config['items_key'] ?? 'items'] ?? [];
        $operation = $config['operation'] ?? 'count';

        return match ($operation) {
            'count' => ['result' => count($items)],
            'sum' => ['result' => array_sum(array_column($items, $config['field'] ?? 'value'))],
            'avg' => ['result' => count($items) > 0 ? array_sum(array_column($items, $config['field'] ?? 'value')) / count($items) : 0],
            'max' => ['result' => max(array_column($items, $config['field'] ?? 'value'))],
            'min' => ['result' => min(array_column($items, $config['field'] ?? 'value'))],
            default => ['result' => null],
        };
    }

    // ================== Helper Methods ==================

    private function replaceVariables(string $template, array $data): string
    {
        return preg_replace_callback('/\{\{(\w+(?:\.\w+)*)\}\}/', function ($matches) use ($data) {
            return $this->getNestedValue($data, $matches[1]) ?? $matches[0];
        }, $template);
    }

    private function replaceVariablesInArray(array $array, array $data): array
    {
        $result = [];
        foreach ($array as $key => $value) {
            if (is_string($value)) {
                $result[$key] = $this->replaceVariables($value, $data);
            } elseif (is_array($value)) {
                $result[$key] = $this->replaceVariablesInArray($value, $data);
            } else {
                $result[$key] = $value;
            }
        }
        return $result;
    }

    private function getNestedValue(array $data, string $path): mixed
    {
        $keys = explode('.', $path);
        $value = $data;

        foreach ($keys as $key) {
            if (is_array($value) && isset($value[$key])) {
                $value = $value[$key];
            } else {
                return null;
            }
        }

        return $value;
    }

    private function evaluateCondition(array $condition, array $data): bool
    {
        $left = $this->replaceVariables($condition['left'] ?? '', $data);
        $right = $this->replaceVariables($condition['right'] ?? '', $data);
        $operator = $condition['operator'] ?? '==';

        return match ($operator) {
            '==' => $left == $right,
            '!=' => $left != $right,
            '>' => $left > $right,
            '<' => $left < $right,
            '>=' => $left >= $right,
            '<=' => $left <= $right,
            'contains' => str_contains($left, $right),
            'starts_with' => str_starts_with($left, $right),
            'ends_with' => str_ends_with($left, $right),
            'empty' => empty($left),
            'not_empty' => !empty($left),
            default => false,
        };
    }

    private function geoLookup(string $ip): array
    {
        // Placeholder for GeoIP lookup
        return [
            'country' => 'Unknown',
            'city' => 'Unknown',
            'lat' => 0,
            'lon' => 0,
        ];
    }
}
