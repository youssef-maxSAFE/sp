<?php
/**
 * Notification Service
 * Slack, Microsoft Teams, Email, and in-app notifications
 */

namespace App\Core;

class NotificationService
{
    private Database $db;
    private array $config;

    public function __construct()
    {
        $this->db = Database::getInstance();
        $this->config = require dirname(__DIR__) . '/config/config.php';
    }

    /**
     * Send notification to all configured channels
     */
    public function notify(array $data, array $channels = ['app', 'email', 'slack', 'teams']): array
    {
        $results = [];

        foreach ($channels as $channel) {
            try {
                $result = match ($channel) {
                    'app' => $this->sendAppNotification($data),
                    'email' => $this->sendEmail($data),
                    'slack' => $this->sendSlack($data),
                    'teams' => $this->sendTeams($data),
                    default => null,
                };
                $results[$channel] = ['success' => true, 'result' => $result];
            } catch (\Exception $e) {
                $results[$channel] = ['success' => false, 'error' => $e->getMessage()];
            }
        }

        return $results;
    }

    /**
     * Send in-app notification
     */
    public function sendAppNotification(array $data): int
    {
        $recipients = $data['recipients'] ?? [];
        $count = 0;

        foreach ($recipients as $userId) {
            $this->db->insert('notifications', [
                'user_id' => $userId,
                'type' => $data['type'] ?? 'system',
                'title' => $data['title'],
                'message' => $data['message'],
                'link' => $data['link'] ?? null,
            ]);
            $count++;
        }

        return $count;
    }

    /**
     * Send Slack notification
     */
    public function sendSlack(array $data): array
    {
        $webhookUrl = $this->config['notifications']['slack']['webhook_url'] ?? getenv('SLACK_WEBHOOK_URL');
        
        if (empty($webhookUrl)) {
            throw new \Exception('Slack webhook URL not configured');
        }

        $severity = $data['severity'] ?? 'info';
        $color = match ($severity) {
            'critical' => '#dc2626',
            'high' => '#ea580c',
            'medium' => '#eab308',
            'low' => '#22c55e',
            default => '#3b82f6',
        };

        $payload = [
            'attachments' => [[
                'color' => $color,
                'blocks' => [
                    [
                        'type' => 'header',
                        'text' => [
                            'type' => 'plain_text',
                            'text' => $data['title'],
                            'emoji' => true,
                        ],
                    ],
                    [
                        'type' => 'section',
                        'text' => [
                            'type' => 'mrkdwn',
                            'text' => $data['message'],
                        ],
                    ],
                ],
            ]],
        ];

        // Add fields if present
        if (!empty($data['fields'])) {
            $fields = [];
            foreach ($data['fields'] as $key => $value) {
                $fields[] = [
                    'type' => 'mrkdwn',
                    'text' => "*{$key}*\n{$value}",
                ];
            }
            $payload['attachments'][0]['blocks'][] = [
                'type' => 'section',
                'fields' => $fields,
            ];
        }

        // Add action buttons
        if (!empty($data['link'])) {
            $payload['attachments'][0]['blocks'][] = [
                'type' => 'actions',
                'elements' => [[
                    'type' => 'button',
                    'text' => [
                        'type' => 'plain_text',
                        'text' => 'View in SOC Platform',
                    ],
                    'url' => $data['link'],
                    'style' => 'primary',
                ]],
            ];
        }

        return $this->sendWebhook($webhookUrl, $payload);
    }

    /**
     * Send Microsoft Teams notification
     */
    public function sendTeams(array $data): array
    {
        $webhookUrl = $this->config['notifications']['teams']['webhook_url'] ?? getenv('TEAMS_WEBHOOK_URL');
        
        if (empty($webhookUrl)) {
            throw new \Exception('Teams webhook URL not configured');
        }

        $severity = $data['severity'] ?? 'info';
        $themeColor = match ($severity) {
            'critical' => 'dc2626',
            'high' => 'ea580c',
            'medium' => 'eab308',
            'low' => '22c55e',
            default => '3b82f6',
        };

        $payload = [
            '@type' => 'MessageCard',
            '@context' => 'http://schema.org/extensions',
            'themeColor' => $themeColor,
            'summary' => $data['title'],
            'sections' => [[
                'activityTitle' => $data['title'],
                'activitySubtitle' => 'AMṬṬA SOC Platform',
                'activityImage' => $this->config['app']['url'] . '/assets/img/logo.png',
                'text' => $data['message'],
                'facts' => [],
            ]],
        ];

        // Add facts/fields
        if (!empty($data['fields'])) {
            foreach ($data['fields'] as $key => $value) {
                $payload['sections'][0]['facts'][] = [
                    'name' => $key,
                    'value' => $value,
                ];
            }
        }

        // Add action button
        if (!empty($data['link'])) {
            $payload['potentialAction'] = [[
                '@type' => 'OpenUri',
                'name' => 'View in SOC Platform',
                'targets' => [[
                    'os' => 'default',
                    'uri' => $data['link'],
                ]],
            ]];
        }

        return $this->sendWebhook($webhookUrl, $payload);
    }

    /**
     * Send email notification
     */
    public function sendEmail(array $data): bool
    {
        $config = $this->config['notifications']['email'];
        
        if (!$config['enabled']) {
            return false;
        }

        $recipients = $data['email_recipients'] ?? [];
        if (empty($recipients)) {
            return false;
        }

        $severity = $data['severity'] ?? 'info';
        $severityEmoji = match ($severity) {
            'critical' => '🔴',
            'high' => '🟠',
            'medium' => '🟡',
            'low' => '🟢',
            default => '🔵',
        };

        $subject = "{$severityEmoji} [{$severity}] {$data['title']}";
        
        $body = $this->buildEmailHtml($data);

        // Use PHPMailer in production
        $headers = [
            'MIME-Version: 1.0',
            'Content-type: text/html; charset=utf-8',
            'From: ' . $config['from_name'] . ' <' . $config['from_address'] . '>',
        ];

        foreach ($recipients as $recipient) {
            mail($recipient, $subject, $body, implode("\r\n", $headers));
        }

        return true;
    }

    /**
     * Build HTML email template
     */
    private function buildEmailHtml(array $data): string
    {
        $severity = $data['severity'] ?? 'info';
        $color = match ($severity) {
            'critical' => '#dc2626',
            'high' => '#ea580c',
            'medium' => '#eab308',
            'low' => '#22c55e',
            default => '#3b82f6',
        };

        $fieldsHtml = '';
        if (!empty($data['fields'])) {
            foreach ($data['fields'] as $key => $value) {
                $fieldsHtml .= "<tr><td style='padding:8px;border-bottom:1px solid #e5e7eb;color:#64748b;'>{$key}</td><td style='padding:8px;border-bottom:1px solid #e5e7eb;'>{$value}</td></tr>";
            }
        }

        $actionButton = '';
        if (!empty($data['link'])) {
            $actionButton = "<a href='{$data['link']}' style='display:inline-block;padding:12px 24px;background:{$color};color:white;text-decoration:none;border-radius:6px;margin-top:20px;'>View in SOC Platform</a>";
        }

        return <<<HTML
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
</head>
<body style="font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;background:#f1f5f9;padding:40px 20px;">
    <div style="max-width:600px;margin:0 auto;background:white;border-radius:12px;overflow:hidden;box-shadow:0 4px 6px rgba(0,0,0,0.1);">
        <div style="background:#0a1628;padding:24px;text-align:center;">
            <h1 style="color:#d4a853;margin:0;font-size:24px;">AMṬṬA SOC</h1>
        </div>
        <div style="border-left:4px solid {$color};padding:24px;">
            <h2 style="margin:0 0 16px;color:#1e293b;">{$data['title']}</h2>
            <p style="color:#64748b;line-height:1.6;margin:0 0 20px;">{$data['message']}</p>
            
            <table style="width:100%;border-collapse:collapse;">
                {$fieldsHtml}
            </table>
            
            {$actionButton}
        </div>
        <div style="background:#f8fafc;padding:16px 24px;text-align:center;color:#94a3b8;font-size:12px;">
            © 2025 AMṬṬA SOC Platform
        </div>
    </div>
</body>
</html>
HTML;
    }

    /**
     * Send webhook request
     */
    private function sendWebhook(string $url, array $payload): array
    {
        $ch = curl_init($url);
        
        curl_setopt_array($ch, [
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_POST => true,
            CURLOPT_POSTFIELDS => json_encode($payload),
            CURLOPT_HTTPHEADER => ['Content-Type: application/json'],
            CURLOPT_TIMEOUT => 10,
        ]);

        $response = curl_exec($ch);
        $httpCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $error = curl_error($ch);
        curl_close($ch);

        if ($error) {
            throw new \Exception("Webhook error: $error");
        }

        return [
            'status' => $httpCode,
            'response' => $response,
        ];
    }

    /**
     * Notify on critical incident
     */
    public function notifyIncident(array $incident, string $event = 'created'): void
    {
        $severity = $incident['severity'];
        $title = match ($event) {
            'created' => "🚨 New {$severity} Incident",
            'escalated' => "⬆️ Incident Escalated to {$incident['assigned_tier']}",
            'sla_breach' => "⏰ SLA Breach Alert",
            default => "📋 Incident Update",
        };

        $this->notify([
            'title' => $title,
            'message' => $incident['title'],
            'severity' => $severity,
            'link' => $this->config['app']['url'] . '/incidents/' . $incident['id'],
            'fields' => [
                'Incident ID' => $incident['incident_number'],
                'Category' => $incident['category'],
                'Severity' => strtoupper($severity),
                'Status' => $incident['status'],
            ],
            'recipients' => $this->getNotificationRecipients($severity),
        ]);
    }

    /**
     * Get notification recipients based on severity
     */
    private function getNotificationRecipients(string $severity): array
    {
        $roles = match ($severity) {
            'critical' => ['admin', 'soc_manager', 'analyst_t3', 'analyst_t2'],
            'high' => ['soc_manager', 'analyst_t3', 'analyst_t2'],
            'medium' => ['analyst_t2', 'analyst_t1'],
            default => ['analyst_t1'],
        };

        $placeholders = implode(',', array_fill(0, count($roles), '?'));
        $users = $this->db->fetchAll(
            "SELECT id FROM users WHERE role IN ($placeholders) AND is_active = 1",
            $roles
        );

        return array_column($users, 'id');
    }
}
