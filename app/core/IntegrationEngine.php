<?php
/**
 * API Integration Engine
 * Handles all external API communications with SIEM, EDR, NDR, SOAR, etc.
 */

namespace App\Core;

class IntegrationEngine
{
    private Database $db;
    private array $config;
    private string $encryptionKey;

    public function __construct()
    {
        $this->db = Database::getInstance();
        $this->config = require dirname(__DIR__) . '/config/config.php';
        $this->encryptionKey = $this->config['encryption']['key'];
    }

    /**
     * Encrypt API credentials
     */
    public function encryptCredentials(string $data): string
    {
        $iv = openssl_random_pseudo_bytes(16);
        $encrypted = openssl_encrypt(
            $data,
            $this->config['encryption']['method'],
            $this->encryptionKey,
            0,
            $iv
        );
        return base64_encode($iv . $encrypted);
    }

    /**
     * Decrypt API credentials
     */
    public function decryptCredentials(string $data): string
    {
        $data = base64_decode($data);
        $iv = substr($data, 0, 16);
        $encrypted = substr($data, 16);
        return openssl_decrypt(
            $encrypted,
            $this->config['encryption']['method'],
            $this->encryptionKey,
            0,
            $iv
        );
    }

    /**
     * Register a new integration
     */
    public function registerIntegration(array $data): int
    {
        if (!empty($data['api_key'])) {
            $data['api_key_encrypted'] = $this->encryptCredentials($data['api_key']);
            unset($data['api_key']);
        }

        if (!empty($data['auth_config'])) {
            $data['auth_config'] = json_encode($data['auth_config']);
        }

        if (!empty($data['headers'])) {
            $data['headers'] = json_encode($data['headers']);
        }

        return $this->db->insert('integrations', $data);
    }

    /**
     * Get integration by ID
     */
    public function getIntegration(int $id): ?array
    {
        return $this->db->fetch(
            "SELECT * FROM integrations WHERE id = ?",
            [$id]
        );
    }

    /**
     * Get all active integrations
     */
    public function getActiveIntegrations(?string $type = null): array
    {
        $sql = "SELECT * FROM integrations WHERE is_active = 1";
        $params = [];

        if ($type) {
            $sql .= " AND type = ?";
            $params[] = $type;
        }

        return $this->db->fetchAll($sql, $params);
    }

    /**
     * Make API request to an integration
     */
    public function apiRequest(int $integrationId, string $endpoint, string $method = 'GET', array $data = []): array
    {
        $integration = $this->getIntegration($integrationId);
        if (!$integration) {
            throw new \Exception("Integration not found");
        }

        $url = rtrim($integration['api_url'], '/') . '/' . ltrim($endpoint, '/');
        $headers = $this->buildHeaders($integration);
        
        $startTime = microtime(true);
        
        try {
            $response = $this->executeRequest($url, $method, $headers, $data);
            $duration = (int)((microtime(true) - $startTime) * 1000);
            
            // Log the API call
            $this->logApiCall($integrationId, $endpoint, $method, $data, $response, $duration);
            
            // Update last sync time
            $this->db->update('integrations', ['last_sync' => date('Y-m-d H:i:s')], 'id = ?', [$integrationId]);
            
            return $response;
        } catch (\Exception $e) {
            $duration = (int)((microtime(true) - $startTime) * 1000);
            $this->logApiCall($integrationId, $endpoint, $method, $data, null, $duration, $e->getMessage());
            throw $e;
        }
    }

    /**
     * Build request headers based on auth type
     */
    private function buildHeaders(array $integration): array
    {
        $headers = ['Content-Type: application/json'];
        
        if (!empty($integration['headers'])) {
            $customHeaders = json_decode($integration['headers'], true);
            foreach ($customHeaders as $key => $value) {
                $headers[] = "$key: $value";
            }
        }

        switch ($integration['auth_type']) {
            case 'api_key':
                $apiKey = $this->decryptCredentials($integration['api_key_encrypted']);
                $authConfig = json_decode($integration['auth_config'] ?? '{}', true);
                $headerName = $authConfig['header_name'] ?? 'X-API-Key';
                $headers[] = "$headerName: $apiKey";
                break;

            case 'basic':
                $authConfig = json_decode($integration['auth_config'] ?? '{}', true);
                $credentials = base64_encode($authConfig['username'] . ':' . $this->decryptCredentials($integration['api_key_encrypted']));
                $headers[] = "Authorization: Basic $credentials";
                break;

            case 'oauth2':
                $token = $this->getOAuthToken($integration);
                $headers[] = "Authorization: Bearer $token";
                break;
        }

        return $headers;
    }

    /**
     * Execute HTTP request
     */
    private function executeRequest(string $url, string $method, array $headers, array $data): array
    {
        $ch = curl_init();

        curl_setopt_array($ch, [
            CURLOPT_URL => $url,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_SSL_VERIFYPEER => true,
        ]);

        switch (strtoupper($method)) {
            case 'POST':
                curl_setopt($ch, CURLOPT_POST, true);
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
                break;
            case 'PUT':
                curl_setopt($ch, CURLOPT_CUSTOMREQUEST, 'PUT');
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
                break;
            case 'DELETE':
                curl_setopt($ch, CURLOPT_CUSTOMREQUEST, 'DELETE');
                break;
            case 'PATCH':
                curl_setopt($ch, CURLOPT_CUSTOMREQUEST, 'PATCH');
                curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($data));
                break;
        }

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = curl_error($ch);
        curl_close($ch);

        if ($error) {
            throw new \Exception("CURL Error: $error");
        }

        return [
            'code' => $httpCode,
            'data' => json_decode($response, true) ?? $response,
        ];
    }

    /**
     * Get OAuth2 token
     */
    private function getOAuthToken(array $integration): string
    {
        $authConfig = json_decode($integration['auth_config'] ?? '{}', true);
        
        $ch = curl_init($authConfig['token_url']);
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => http_build_query([
                'grant_type' => 'client_credentials',
                'client_id' => $authConfig['client_id'],
                'client_secret' => $this->decryptCredentials($integration['api_key_encrypted']),
            ]),
            CURLOPT_HTTPHEADER => ['Content-Type: application/x-www-form-urlencoded'],
        ]);

        $response = curl_exec($ch);
        curl_close($ch);

        $data = json_decode($response, true);
        if (empty($data['access_token'])) {
            throw new \Exception("Failed to obtain OAuth token");
        }

        return $data['access_token'];
    }

    /**
     * Log API call for auditing
     */
    private function logApiCall(int $integrationId, string $endpoint, string $method, array $request, ?array $response, int $duration, ?string $error = null): void
    {
        $this->db->insert('api_logs', [
            'integration_id' => $integrationId,
            'endpoint' => $endpoint,
            'method' => $method,
            'request_data' => json_encode($request),
            'response_code' => $response['code'] ?? null,
            'response_data' => $response ? json_encode($response['data']) : null,
            'duration_ms' => $duration,
            'error_message' => $error,
        ]);
    }

    /**
     * Test integration connectivity
     */
    public function testIntegration(int $id): array
    {
        $integration = $this->getIntegration($id);
        if (!$integration) {
            return ['success' => false, 'message' => 'Integration not found'];
        }

        try {
            // Try a simple health check request
            $response = $this->apiRequest($id, '/health', 'GET');
            
            $status = $response['code'] >= 200 && $response['code'] < 300 ? 'healthy' : 'degraded';
            $this->db->update('integrations', ['health_status' => $status], 'id = ?', [$id]);
            
            return [
                'success' => true,
                'status' => $status,
                'response_code' => $response['code'],
            ];
        } catch (\Exception $e) {
            $this->db->update('integrations', ['health_status' => 'offline'], 'id = ?', [$id]);
            return [
                'success' => false,
                'status' => 'offline',
                'message' => $e->getMessage(),
            ];
        }
    }

    /**
     * Fetch alerts from SIEM
     */
    public function fetchSiemAlerts(int $integrationId, array $filters = []): array
    {
        $integration = $this->getIntegration($integrationId);
        $templates = $this->config['integration_templates']['siem'];
        
        $endpoint = '/api/v1/alerts'; // Default
        if (!empty($templates[$integration['vendor']]['endpoints']['alerts'])) {
            $endpoint = $templates[$integration['vendor']]['endpoints']['alerts'];
        }

        return $this->apiRequest($integrationId, $endpoint, 'GET', $filters);
    }

    /**
     * Fetch threats from EDR
     */
    public function fetchEdrThreats(int $integrationId, array $filters = []): array
    {
        $integration = $this->getIntegration($integrationId);
        $templates = $this->config['integration_templates']['edr'];
        
        $endpoint = '/api/v1/threats';
        if (!empty($templates[$integration['vendor']]['endpoints']['threats'])) {
            $endpoint = $templates[$integration['vendor']]['endpoints']['threats'];
        }

        return $this->apiRequest($integrationId, $endpoint, 'GET', $filters);
    }

    /**
     * Isolate host via EDR
     */
    public function isolateHost(int $integrationId, string $hostId): array
    {
        return $this->apiRequest($integrationId, "/hosts/$hostId/isolate", 'POST');
    }

    /**
     * Block IP via firewall
     */
    public function blockIp(int $integrationId, string $ip, string $reason = ''): array
    {
        return $this->apiRequest($integrationId, '/security-rules', 'POST', [
            'action' => 'block',
            'source' => $ip,
            'description' => $reason,
        ]);
    }

    /**
     * Lookup IOC in threat intel platforms
     */
    public function lookupIoc(string $iocType, string $iocValue): array
    {
        $results = [];
        $threatIntelIntegrations = $this->getActiveIntegrations('threat_intel');

        foreach ($threatIntelIntegrations as $integration) {
            try {
                $endpoint = $this->getIocEndpoint($integration['vendor'], $iocType, $iocValue);
                $response = $this->apiRequest($integration['id'], $endpoint);
                $results[$integration['name']] = $response['data'];
            } catch (\Exception $e) {
                $results[$integration['name']] = ['error' => $e->getMessage()];
            }
        }

        return $results;
    }

    /**
     * Get IOC endpoint based on vendor and type
     */
    private function getIocEndpoint(string $vendor, string $type, string $value): string
    {
        $templates = $this->config['integration_templates']['threat_intel'][$vendor] ?? null;
        if (!$templates) {
            return "/ioc/$type/$value";
        }

        $endpoint = $templates['endpoints'][$type] ?? $templates['endpoints']['ip'] ?? "/ioc/$value";
        return str_replace(['{id}', '{ip}', '{url}', '{domain}', '{hash}'], $value, $endpoint);
    }
}
