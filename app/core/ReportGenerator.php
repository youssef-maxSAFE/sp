<?php
/**
 * PDF Report Generator
 * Generates incident reports, KPI dashboards, and compliance reports
 */

namespace App\Core;

class ReportGenerator
{
    private Database $db;
    private IncidentManager $incidents;
    private MitreAttack $mitre;
    private array $config;

    public function __construct()
    {
        $this->db = Database::getInstance();
        $this->incidents = new IncidentManager();
        $this->mitre = new MitreAttack();
        $this->config = require dirname(__DIR__) . '/config/config.php';
    }

    /**
     * Generate incident report PDF
     */
    public function generateIncidentReport(int $incidentId): string
    {
        $incident = $this->incidents->getIncident($incidentId);
        if (!$incident) {
            throw new \Exception("Incident not found");
        }

        $html = $this->buildIncidentReportHtml($incident);
        return $this->generatePdf($html, "incident-{$incident['incident_number']}.pdf");
    }

    /**
     * Generate monthly SOC report
     */
    public function generateMonthlyReport(int $year, int $month): string
    {
        $startDate = sprintf('%04d-%02d-01', $year, $month);
        $endDate = date('Y-m-t', strtotime($startDate));

        $stats = $this->getMonthlyStats($startDate, $endDate);
        $html = $this->buildMonthlyReportHtml($stats, $year, $month);
        
        return $this->generatePdf($html, "soc-report-{$year}-{$month}.pdf");
    }

    /**
     * Generate executive summary report
     */
    public function generateExecutiveReport(string $startDate, string $endDate): string
    {
        $stats = $this->getExecutiveStats($startDate, $endDate);
        $html = $this->buildExecutiveReportHtml($stats, $startDate, $endDate);
        
        return $this->generatePdf($html, "executive-report-{$startDate}-to-{$endDate}.pdf");
    }

    /**
     * Get monthly statistics
     */
    private function getMonthlyStats(string $startDate, string $endDate): array
    {
        return [
            'total_incidents' => $this->db->fetch(
                "SELECT COUNT(*) as count FROM incidents WHERE DATE(created_at) BETWEEN ? AND ?",
                [$startDate, $endDate]
            )['count'],
            
            'by_severity' => $this->db->fetchAll(
                "SELECT severity, COUNT(*) as count FROM incidents 
                 WHERE DATE(created_at) BETWEEN ? AND ? GROUP BY severity",
                [$startDate, $endDate]
            ),
            
            'by_category' => $this->db->fetchAll(
                "SELECT category, COUNT(*) as count FROM incidents 
                 WHERE DATE(created_at) BETWEEN ? AND ? GROUP BY category ORDER BY count DESC",
                [$startDate, $endDate]
            ),
            
            'by_status' => $this->db->fetchAll(
                "SELECT status, COUNT(*) as count FROM incidents 
                 WHERE DATE(created_at) BETWEEN ? AND ? GROUP BY status",
                [$startDate, $endDate]
            ),
            
            'sla_compliance' => $this->db->fetch(
                "SELECT 
                    COUNT(*) as total,
                    SUM(CASE WHEN sla_breach = 0 THEN 1 ELSE 0 END) as compliant
                 FROM incidents WHERE DATE(created_at) BETWEEN ? AND ?",
                [$startDate, $endDate]
            ),
            
            'metrics' => $this->db->fetch(
                "SELECT 
                    AVG(TIMESTAMPDIFF(MINUTE, alert_time, acknowledgment_time)) as avg_mttr,
                    AVG(TIMESTAMPDIFF(MINUTE, alert_time, containment_time)) as avg_mttc,
                    AVG(TIMESTAMPDIFF(MINUTE, alert_time, closure_time)) as avg_resolution
                 FROM incidents 
                 WHERE DATE(created_at) BETWEEN ? AND ? AND closure_time IS NOT NULL",
                [$startDate, $endDate]
            ),
            
            'top_incidents' => $this->db->fetchAll(
                "SELECT * FROM incidents 
                 WHERE DATE(created_at) BETWEEN ? AND ? 
                 ORDER BY severity = 'critical' DESC, severity = 'high' DESC, created_at DESC
                 LIMIT 10",
                [$startDate, $endDate]
            ),
            
            'daily_trend' => $this->db->fetchAll(
                "SELECT DATE(created_at) as date, COUNT(*) as count 
                 FROM incidents WHERE DATE(created_at) BETWEEN ? AND ? 
                 GROUP BY DATE(created_at) ORDER BY date",
                [$startDate, $endDate]
            ),
        ];
    }

    /**
     * Get executive statistics
     */
    private function getExecutiveStats(string $startDate, string $endDate): array
    {
        $stats = $this->getMonthlyStats($startDate, $endDate);
        
        // Add trend comparison with previous period
        $periodDays = (strtotime($endDate) - strtotime($startDate)) / 86400;
        $prevStart = date('Y-m-d', strtotime($startDate) - ($periodDays * 86400));
        $prevEnd = date('Y-m-d', strtotime($startDate) - 86400);
        
        $stats['previous_period'] = [
            'total_incidents' => $this->db->fetch(
                "SELECT COUNT(*) as count FROM incidents WHERE DATE(created_at) BETWEEN ? AND ?",
                [$prevStart, $prevEnd]
            )['count'],
        ];

        // MITRE ATT&CK coverage
        $incidentIds = array_column($stats['top_incidents'], 'id');
        if (!empty($incidentIds)) {
            $stats['mitre_layer'] = $this->mitre->generateNavigatorLayer($incidentIds);
        }

        return $stats;
    }

    /**
     * Build incident report HTML
     */
    private function buildIncidentReportHtml(array $incident): string
    {
        $mitreHtml = '';
        if (!empty($incident['enrichment_data']['mitre_attack'])) {
            $mitreHtml = '<h3>MITRE ATT&CK Mapping</h3><table class="data-table"><thead><tr><th>Technique ID</th><th>Name</th><th>Confidence</th></tr></thead><tbody>';
            foreach ($incident['enrichment_data']['mitre_attack'] as $m) {
                $mitreHtml .= "<tr><td>{$m['technique_id']}</td><td>{$m['technique_name']}</td><td>{$m['confidence']}</td></tr>";
            }
            $mitreHtml .= '</tbody></table>';
        }

        $timelineHtml = '';
        foreach ($incident['timeline'] as $event) {
            $time = date('Y-m-d H:i', strtotime($event['created_at']));
            $timelineHtml .= "<div class='timeline-item'><span class='time'>{$time}</span><span class='event'>{$event['description']}</span></div>";
        }

        $tasksHtml = '';
        foreach ($incident['tasks'] as $task) {
            $status = $task['status'];
            $tasksHtml .= "<tr><td>{$task['task_name']}</td><td>{$task['phase']}</td><td class='status-{$status}'>{$status}</td></tr>";
        }

        return $this->wrapInTemplate("Incident Report: {$incident['incident_number']}", <<<HTML
<div class="report-header">
    <div class="incident-badge severity-{$incident['severity']}">{$incident['severity']}</div>
    <h1>{$incident['incident_number']}</h1>
    <h2>{$incident['title']}</h2>
</div>

<div class="section">
    <h3>Incident Details</h3>
    <table class="info-table">
        <tr><td>Category</td><td>{$incident['category']}</td></tr>
        <tr><td>Subcategory</td><td>{$incident['subcategory']}</td></tr>
        <tr><td>Status</td><td>{$incident['status']}</td></tr>
        <tr><td>Assigned To</td><td>{$incident['assigned_name']} ({$incident['assigned_tier']})</td></tr>
        <tr><td>Detection Time</td><td>{$incident['detection_time']}</td></tr>
        <tr><td>Alert Time</td><td>{$incident['alert_time']}</td></tr>
        <tr><td>Containment Time</td><td>{$incident['containment_time']}</td></tr>
        <tr><td>Resolution Time</td><td>{$incident['resolution_time']}</td></tr>
    </table>
</div>

<div class="section">
    <h3>Description</h3>
    <p>{$incident['description']}</p>
</div>

<div class="section">
    <h3>SLA Status</h3>
    <div class="sla-grid">
        <div class="sla-item">
            <span class="label">Acknowledgment</span>
            <span class="value status-{$incident['sla_status']['acknowledgment']['status']}">{$incident['sla_status']['acknowledgment']['status']}</span>
        </div>
        <div class="sla-item">
            <span class="label">Containment</span>
            <span class="value status-{$incident['sla_status']['containment']['status']}">{$incident['sla_status']['containment']['status']}</span>
        </div>
        <div class="sla-item">
            <span class="label">Resolution</span>
            <span class="value status-{$incident['sla_status']['resolution']['status']}">{$incident['sla_status']['resolution']['status']}</span>
        </div>
    </div>
</div>

{$mitreHtml}

<div class="section">
    <h3>Response Tasks</h3>
    <table class="data-table">
        <thead><tr><th>Task</th><th>Phase</th><th>Status</th></tr></thead>
        <tbody>{$tasksHtml}</tbody>
    </table>
</div>

<div class="section">
    <h3>Timeline</h3>
    <div class="timeline">{$timelineHtml}</div>
</div>

<div class="section">
    <h3>Root Cause</h3>
    <p>{$incident['root_cause']}</p>
</div>

<div class="section">
    <h3>Lessons Learned</h3>
    <p>{$incident['lessons_learned']}</p>
</div>
HTML
        );
    }

    /**
     * Build monthly report HTML
     */
    private function buildMonthlyReportHtml(array $stats, int $year, int $month): string
    {
        $monthName = date('F', mktime(0, 0, 0, $month, 1));
        
        $slaRate = $stats['sla_compliance']['total'] > 0 
            ? round(($stats['sla_compliance']['compliant'] / $stats['sla_compliance']['total']) * 100, 1)
            : 0;

        $severityHtml = '';
        foreach ($stats['by_severity'] as $s) {
            $severityHtml .= "<div class='stat-box severity-{$s['severity']}'><span class='value'>{$s['count']}</span><span class='label'>{$s['severity']}</span></div>";
        }

        $categoryHtml = '';
        foreach ($stats['by_category'] as $c) {
            $categoryHtml .= "<tr><td>{$c['category']}</td><td>{$c['count']}</td></tr>";
        }

        $topIncidentsHtml = '';
        foreach ($stats['top_incidents'] as $inc) {
            $topIncidentsHtml .= "<tr><td>{$inc['incident_number']}</td><td>{$inc['title']}</td><td class='severity-{$inc['severity']}'>{$inc['severity']}</td><td>{$inc['status']}</td></tr>";
        }

        return $this->wrapInTemplate("SOC Monthly Report - {$monthName} {$year}", <<<HTML
<div class="report-header">
    <h1>Security Operations Center</h1>
    <h2>Monthly Report - {$monthName} {$year}</h2>
</div>

<div class="section">
    <h3>Executive Summary</h3>
    <div class="kpi-grid">
        <div class="kpi-box">
            <span class="value">{$stats['total_incidents']}</span>
            <span class="label">Total Incidents</span>
        </div>
        <div class="kpi-box">
            <span class="value">{$slaRate}%</span>
            <span class="label">SLA Compliance</span>
        </div>
        <div class="kpi-box">
            <span class="value">{$stats['metrics']['avg_mttr']} min</span>
            <span class="label">Avg MTTR</span>
        </div>
        <div class="kpi-box">
            <span class="value">{$stats['metrics']['avg_mttc']} min</span>
            <span class="label">Avg MTTC</span>
        </div>
    </div>
</div>

<div class="section">
    <h3>Incidents by Severity</h3>
    <div class="severity-grid">{$severityHtml}</div>
</div>

<div class="section">
    <h3>Incidents by Category</h3>
    <table class="data-table">
        <thead><tr><th>Category</th><th>Count</th></tr></thead>
        <tbody>{$categoryHtml}</tbody>
    </table>
</div>

<div class="section">
    <h3>Notable Incidents</h3>
    <table class="data-table">
        <thead><tr><th>ID</th><th>Title</th><th>Severity</th><th>Status</th></tr></thead>
        <tbody>{$topIncidentsHtml}</tbody>
    </table>
</div>

<div class="section">
    <h3>Recommendations</h3>
    <ul>
        <li>Continue monitoring for phishing campaigns</li>
        <li>Review detection rules for false positive reduction</li>
        <li>Update playbooks based on lessons learned</li>
    </ul>
</div>
HTML
        );
    }

    /**
     * Build executive report HTML
     */
    private function buildExecutiveReportHtml(array $stats, string $startDate, string $endDate): string
    {
        $trend = $stats['previous_period']['total_incidents'] > 0
            ? round((($stats['total_incidents'] - $stats['previous_period']['total_incidents']) / $stats['previous_period']['total_incidents']) * 100, 1)
            : 0;
        $trendIcon = $trend > 0 ? '↑' : ($trend < 0 ? '↓' : '→');
        $trendClass = $trend > 0 ? 'trend-up' : ($trend < 0 ? 'trend-down' : 'trend-neutral');

        return $this->wrapInTemplate("Executive Security Report", <<<HTML
<div class="report-header executive">
    <h1>Executive Security Report</h1>
    <h2>{$startDate} to {$endDate}</h2>
</div>

<div class="section highlight">
    <h3>Key Metrics</h3>
    <div class="kpi-grid large">
        <div class="kpi-box">
            <span class="value">{$stats['total_incidents']}</span>
            <span class="label">Total Incidents</span>
            <span class="trend {$trendClass}">{$trendIcon} {$trend}% vs previous period</span>
        </div>
    </div>
</div>

<div class="section">
    <h3>Risk Posture</h3>
    <p>Security operations maintained effective incident response capabilities throughout the reporting period.</p>
</div>
HTML
        );
    }

    /**
     * Wrap content in HTML template with Amṭṭa styling
     */
    private function wrapInTemplate(string $title, string $content): string
    {
        return <<<HTML
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <title>{$title}</title>
    <style>
        @page { margin: 20mm; }
        body {
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            color: #1e293b;
            line-height: 1.6;
            font-size: 11pt;
        }
        .report-header {
            text-align: center;
            padding: 30px 0;
            border-bottom: 3px solid #d4a853;
            margin-bottom: 30px;
        }
        .report-header h1 {
            color: #0a1628;
            font-size: 24pt;
            margin: 0 0 10px;
        }
        .report-header h2 {
            color: #64748b;
            font-size: 14pt;
            font-weight: normal;
            margin: 0;
        }
        .section {
            margin-bottom: 30px;
            page-break-inside: avoid;
        }
        .section h3 {
            color: #0a1628;
            font-size: 14pt;
            border-bottom: 2px solid #d4a853;
            padding-bottom: 8px;
            margin-bottom: 15px;
        }
        .data-table {
            width: 100%;
            border-collapse: collapse;
            margin: 15px 0;
        }
        .data-table th, .data-table td {
            padding: 10px;
            border: 1px solid #e2e8f0;
            text-align: left;
        }
        .data-table th {
            background: #f1f5f9;
            font-weight: 600;
        }
        .info-table td:first-child {
            font-weight: 600;
            width: 150px;
            color: #64748b;
        }
        .kpi-grid {
            display: flex;
            gap: 20px;
            flex-wrap: wrap;
        }
        .kpi-box {
            flex: 1;
            min-width: 150px;
            text-align: center;
            padding: 20px;
            background: #f8fafc;
            border-radius: 8px;
            border: 1px solid #e2e8f0;
        }
        .kpi-box .value {
            display: block;
            font-size: 28pt;
            font-weight: 700;
            color: #d4a853;
        }
        .kpi-box .label {
            display: block;
            color: #64748b;
            font-size: 10pt;
        }
        .severity-critical { color: #dc2626; }
        .severity-high { color: #ea580c; }
        .severity-medium { color: #eab308; }
        .severity-low { color: #22c55e; }
        .incident-badge {
            display: inline-block;
            padding: 5px 15px;
            border-radius: 20px;
            font-weight: 600;
            text-transform: uppercase;
            font-size: 10pt;
        }
        .incident-badge.severity-critical { background: #fef2f2; color: #dc2626; }
        .incident-badge.severity-high { background: #fff7ed; color: #ea580c; }
        .incident-badge.severity-medium { background: #fefce8; color: #eab308; }
        .incident-badge.severity-low { background: #f0fdf4; color: #22c55e; }
        .timeline-item {
            padding: 10px 0;
            border-left: 2px solid #d4a853;
            padding-left: 15px;
            margin-left: 10px;
        }
        .timeline-item .time {
            color: #64748b;
            font-size: 9pt;
            display: block;
        }
        .sla-grid {
            display: flex;
            gap: 15px;
        }
        .sla-item {
            flex: 1;
            padding: 15px;
            background: #f8fafc;
            border-radius: 8px;
            text-align: center;
        }
        .status-met, .status-on_track { color: #22c55e; }
        .status-warning { color: #eab308; }
        .status-breached { color: #dc2626; }
        footer {
            position: fixed;
            bottom: 0;
            width: 100%;
            text-align: center;
            font-size: 9pt;
            color: #94a3b8;
            padding: 10px 0;
            border-top: 1px solid #e2e8f0;
        }
    </style>
</head>
<body>
    {$content}
    <footer>
        Generated by AMṬṬA SOC Platform on {$this->getCurrentDateTime()}
    </footer>
</body>
</html>
HTML;
    }

    /**
     * Generate PDF from HTML
     * In production, use dompdf, wkhtmltopdf, or headless Chrome
     */
    private function generatePdf(string $html, string $filename): string
    {
        $outputDir = '/var/www/html/storage/reports';
        if (!is_dir($outputDir)) {
            mkdir($outputDir, 0755, true);
        }

        $filepath = $outputDir . '/' . $filename;
        
        // For now, save as HTML (in production, convert to PDF)
        file_put_contents(str_replace('.pdf', '.html', $filepath), $html);

        // If dompdf is available:
        // require_once 'vendor/autoload.php';
        // $dompdf = new \Dompdf\Dompdf();
        // $dompdf->loadHtml($html);
        // $dompdf->setPaper('A4', 'portrait');
        // $dompdf->render();
        // file_put_contents($filepath, $dompdf->output());

        return $filepath;
    }

    private function getCurrentDateTime(): string
    {
        return date('Y-m-d H:i:s');
    }
}
