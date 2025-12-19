-- =====================================================
-- SOC Platform Database Schema
-- Version 1.0 - Designed for ONDA SOC Operations
-- =====================================================

SET NAMES utf8mb4;
SET FOREIGN_KEY_CHECKS = 0;

-- -----------------------------------------------------
-- Users & Authentication
-- -----------------------------------------------------
CREATE TABLE `users` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(50) NOT NULL UNIQUE,
    `email` VARCHAR(100) NOT NULL UNIQUE,
    `password_hash` VARCHAR(255) NOT NULL,
    `full_name` VARCHAR(100) NOT NULL,
    `role` ENUM('admin', 'soc_manager', 'analyst_t3', 'analyst_t2', 'analyst_t1', 'viewer') DEFAULT 'analyst_t1',
    `avatar` VARCHAR(255) DEFAULT NULL,
    `is_active` TINYINT(1) DEFAULT 1,
    `last_login` DATETIME DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_role` (`role`),
    INDEX `idx_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Integrations (SIEM, EDR, NDR, SOAR, etc.)
-- -----------------------------------------------------
CREATE TABLE `integrations` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(100) NOT NULL,
    `type` ENUM('siem', 'edr', 'ndr', 'soar', 'firewall', 'email_gateway', 'threat_intel', 'ticketing', 'custom') NOT NULL,
    `vendor` VARCHAR(100) DEFAULT NULL,
    `api_url` VARCHAR(500) NOT NULL,
    `api_key_encrypted` TEXT DEFAULT NULL,
    `auth_type` ENUM('api_key', 'oauth2', 'basic', 'certificate', 'custom') DEFAULT 'api_key',
    `auth_config` JSON DEFAULT NULL,
    `headers` JSON DEFAULT NULL,
    `is_active` TINYINT(1) DEFAULT 1,
    `last_sync` DATETIME DEFAULT NULL,
    `health_status` ENUM('healthy', 'degraded', 'offline', 'unknown') DEFAULT 'unknown',
    `created_by` INT UNSIGNED,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`created_by`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_type` (`type`),
    INDEX `idx_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Detection Scenarios
-- -----------------------------------------------------
CREATE TABLE `detection_scenarios` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(255) NOT NULL,
    `description` TEXT,
    `category` VARCHAR(100),
    `mitre_tactics` JSON DEFAULT NULL,
    `mitre_techniques` JSON DEFAULT NULL,
    `data_leakage` TINYINT(1) DEFAULT 0,
    `data_alteration` TINYINT(1) DEFAULT 0,
    `app_control` TINYINT(1) DEFAULT 0,
    `service_unavailable` TINYINT(1) DEFAULT 0,
    `severity_default` ENUM('critical', 'high', 'medium', 'low', 'info') DEFAULT 'medium',
    `siem_query` TEXT DEFAULT NULL,
    `is_active` TINYINT(1) DEFAULT 1,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_category` (`category`),
    INDEX `idx_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Playbooks
-- -----------------------------------------------------
CREATE TABLE `playbooks` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(255) NOT NULL,
    `slug` VARCHAR(255) NOT NULL UNIQUE,
    `description` TEXT,
    `triggers` TEXT,
    `target_outcome` TEXT,
    `related_processes` TEXT,
    `version` VARCHAR(20) DEFAULT '1.0',
    `status` ENUM('draft', 'active', 'deprecated', 'archived') DEFAULT 'draft',
    `category` VARCHAR(100) DEFAULT NULL,
    `estimated_duration` INT DEFAULT NULL COMMENT 'In minutes',
    `created_by` INT UNSIGNED,
    `approved_by` INT UNSIGNED DEFAULT NULL,
    `approved_at` DATETIME DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`created_by`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    FOREIGN KEY (`approved_by`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_status` (`status`),
    INDEX `idx_category` (`category`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Playbook Tasks (Workflow Steps)
-- -----------------------------------------------------
CREATE TABLE `playbook_tasks` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `playbook_id` INT UNSIGNED NOT NULL,
    `task_order` INT NOT NULL DEFAULT 0,
    `task_name` VARCHAR(255) NOT NULL,
    `task_details` TEXT,
    `responsible` VARCHAR(100) DEFAULT NULL,
    `phase` ENUM('identification', 'containment', 'eradication', 'recovery', 'lessons_learned') NOT NULL,
    `required_action` TEXT,
    `automation_possible` TINYINT(1) DEFAULT 0,
    `automation_config` JSON DEFAULT NULL COMMENT 'Workflow automation config like n8n',
    `sla_minutes` INT DEFAULT NULL,
    `is_conditional` TINYINT(1) DEFAULT 0,
    `condition_logic` JSON DEFAULT NULL,
    `next_task_on_success` INT UNSIGNED DEFAULT NULL,
    `next_task_on_failure` INT UNSIGNED DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`playbook_id`) REFERENCES `playbooks`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`next_task_on_success`) REFERENCES `playbook_tasks`(`id`) ON DELETE SET NULL,
    FOREIGN KEY (`next_task_on_failure`) REFERENCES `playbook_tasks`(`id`) ON DELETE SET NULL,
    INDEX `idx_playbook` (`playbook_id`),
    INDEX `idx_phase` (`phase`),
    INDEX `idx_order` (`playbook_id`, `task_order`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Workflow Automations (n8n-like)
-- -----------------------------------------------------
CREATE TABLE `workflow_automations` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(255) NOT NULL,
    `description` TEXT,
    `trigger_type` ENUM('manual', 'scheduled', 'webhook', 'event', 'condition') DEFAULT 'manual',
    `trigger_config` JSON DEFAULT NULL,
    `nodes` JSON NOT NULL COMMENT 'Workflow nodes definition',
    `connections` JSON NOT NULL COMMENT 'Node connections',
    `variables` JSON DEFAULT NULL,
    `is_active` TINYINT(1) DEFAULT 0,
    `last_run` DATETIME DEFAULT NULL,
    `run_count` INT DEFAULT 0,
    `created_by` INT UNSIGNED,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`created_by`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_active` (`is_active`),
    INDEX `idx_trigger` (`trigger_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Workflow Execution Logs
-- -----------------------------------------------------
CREATE TABLE `workflow_executions` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `workflow_id` INT UNSIGNED NOT NULL,
    `incident_id` INT UNSIGNED DEFAULT NULL,
    `status` ENUM('pending', 'running', 'completed', 'failed', 'cancelled') DEFAULT 'pending',
    `started_at` DATETIME DEFAULT NULL,
    `completed_at` DATETIME DEFAULT NULL,
    `execution_data` JSON DEFAULT NULL,
    `error_message` TEXT DEFAULT NULL,
    `triggered_by` INT UNSIGNED DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`workflow_id`) REFERENCES `workflow_automations`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`triggered_by`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_workflow` (`workflow_id`),
    INDEX `idx_status` (`status`),
    INDEX `idx_incident` (`incident_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Incidents
-- -----------------------------------------------------
CREATE TABLE `incidents` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `incident_number` VARCHAR(50) NOT NULL UNIQUE,
    `title` VARCHAR(255) NOT NULL,
    `description` TEXT,
    `category` VARCHAR(100) NOT NULL,
    `subcategory` VARCHAR(100) DEFAULT NULL,
    `severity` ENUM('critical', 'high', 'medium', 'low', 'info') NOT NULL DEFAULT 'medium',
    `status` ENUM('new', 'assigned', 'in_progress', 'pending_info', 'contained', 'eradicated', 'recovered', 'closed', 'false_positive') DEFAULT 'new',
    `source` VARCHAR(100) DEFAULT NULL COMMENT 'SIEM, EDR, User Report, etc.',
    `source_reference` VARCHAR(255) DEFAULT NULL,
    `playbook_id` INT UNSIGNED DEFAULT NULL,
    `assigned_to` INT UNSIGNED DEFAULT NULL,
    `assigned_tier` ENUM('T1', 'T2', 'T3') DEFAULT 'T1',
    `detection_time` DATETIME DEFAULT NULL,
    `alert_time` DATETIME DEFAULT NULL,
    `acknowledgment_time` DATETIME DEFAULT NULL,
    `containment_time` DATETIME DEFAULT NULL,
    `resolution_time` DATETIME DEFAULT NULL,
    `closure_time` DATETIME DEFAULT NULL,
    `sla_breach` TINYINT(1) DEFAULT 0,
    `iocs` JSON DEFAULT NULL,
    `affected_assets` JSON DEFAULT NULL,
    `affected_users` JSON DEFAULT NULL,
    `enrichment_data` JSON DEFAULT NULL,
    `root_cause` TEXT DEFAULT NULL,
    `lessons_learned` TEXT DEFAULT NULL,
    `created_by` INT UNSIGNED,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`playbook_id`) REFERENCES `playbooks`(`id`) ON DELETE SET NULL,
    FOREIGN KEY (`assigned_to`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    FOREIGN KEY (`created_by`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_status` (`status`),
    INDEX `idx_severity` (`severity`),
    INDEX `idx_category` (`category`),
    INDEX `idx_assigned` (`assigned_to`),
    INDEX `idx_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Incident Task Execution
-- -----------------------------------------------------
CREATE TABLE `incident_tasks` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `incident_id` INT UNSIGNED NOT NULL,
    `playbook_task_id` INT UNSIGNED DEFAULT NULL,
    `task_name` VARCHAR(255) NOT NULL,
    `task_details` TEXT,
    `status` ENUM('pending', 'in_progress', 'completed', 'skipped', 'failed', 'blocked') DEFAULT 'pending',
    `assigned_to` INT UNSIGNED DEFAULT NULL,
    `started_at` DATETIME DEFAULT NULL,
    `completed_at` DATETIME DEFAULT NULL,
    `notes` TEXT DEFAULT NULL,
    `evidence` JSON DEFAULT NULL,
    `automation_result` JSON DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (`incident_id`) REFERENCES `incidents`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`playbook_task_id`) REFERENCES `playbook_tasks`(`id`) ON DELETE SET NULL,
    FOREIGN KEY (`assigned_to`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_incident` (`incident_id`),
    INDEX `idx_status` (`status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Incident Timeline / Activity Log
-- -----------------------------------------------------
CREATE TABLE `incident_timeline` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `incident_id` INT UNSIGNED NOT NULL,
    `event_type` ENUM('created', 'updated', 'assigned', 'escalated', 'comment', 'evidence_added', 'status_change', 'automation', 'integration_event') NOT NULL,
    `event_data` JSON DEFAULT NULL,
    `description` TEXT,
    `user_id` INT UNSIGNED DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`incident_id`) REFERENCES `incidents`(`id`) ON DELETE CASCADE,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE SET NULL,
    INDEX `idx_incident` (`incident_id`),
    INDEX `idx_type` (`event_type`),
    INDEX `idx_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- KPIs & Metrics
-- -----------------------------------------------------
CREATE TABLE `kpi_definitions` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `name` VARCHAR(255) NOT NULL,
    `description` TEXT,
    `category` VARCHAR(100) DEFAULT NULL,
    `calculation_type` ENUM('count', 'average', 'sum', 'percentage', 'ratio', 'custom') NOT NULL,
    `query` TEXT DEFAULT NULL,
    `target_value` DECIMAL(10,2) DEFAULT NULL,
    `warning_threshold` DECIMAL(10,2) DEFAULT NULL,
    `critical_threshold` DECIMAL(10,2) DEFAULT NULL,
    `unit` VARCHAR(50) DEFAULT NULL,
    `is_active` TINYINT(1) DEFAULT 1,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE `kpi_values` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `kpi_id` INT UNSIGNED NOT NULL,
    `value` DECIMAL(15,4) NOT NULL,
    `period_start` DATE NOT NULL,
    `period_end` DATE NOT NULL,
    `metadata` JSON DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`kpi_id`) REFERENCES `kpi_definitions`(`id`) ON DELETE CASCADE,
    INDEX `idx_kpi` (`kpi_id`),
    INDEX `idx_period` (`period_start`, `period_end`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- RACI Matrix
-- -----------------------------------------------------
CREATE TABLE `raci_matrix` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `activity` VARCHAR(255) NOT NULL,
    `category` VARCHAR(100) DEFAULT NULL,
    `soc_manager` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `analyst_t1` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `analyst_t2` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `analyst_t3` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `rssi` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `point_of_contact` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `it_operations` ENUM('R', 'A', 'C', 'I', '-') DEFAULT '-',
    `description` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_category` (`category`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Assets Inventory
-- -----------------------------------------------------
CREATE TABLE `assets` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `asset_id` VARCHAR(100) NOT NULL UNIQUE,
    `hostname` VARCHAR(255) DEFAULT NULL,
    `ip_address` VARCHAR(45) DEFAULT NULL,
    `mac_address` VARCHAR(17) DEFAULT NULL,
    `asset_type` ENUM('server', 'workstation', 'network_device', 'security_device', 'cloud_resource', 'application', 'database', 'other') NOT NULL,
    `os` VARCHAR(100) DEFAULT NULL,
    `criticality` ENUM('critical', 'high', 'medium', 'low') DEFAULT 'medium',
    `owner` VARCHAR(255) DEFAULT NULL,
    `department` VARCHAR(100) DEFAULT NULL,
    `location` VARCHAR(255) DEFAULT NULL,
    `is_monitored` TINYINT(1) DEFAULT 1,
    `metadata` JSON DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_type` (`asset_type`),
    INDEX `idx_criticality` (`criticality`),
    INDEX `idx_ip` (`ip_address`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Threat Intelligence
-- -----------------------------------------------------
CREATE TABLE `threat_intel` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `ioc_type` ENUM('ip', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'email', 'cve', 'other') NOT NULL,
    `ioc_value` VARCHAR(500) NOT NULL,
    `threat_type` VARCHAR(100) DEFAULT NULL,
    `confidence` ENUM('high', 'medium', 'low') DEFAULT 'medium',
    `severity` ENUM('critical', 'high', 'medium', 'low', 'info') DEFAULT 'medium',
    `source` VARCHAR(255) DEFAULT NULL,
    `first_seen` DATETIME DEFAULT NULL,
    `last_seen` DATETIME DEFAULT NULL,
    `expiry` DATETIME DEFAULT NULL,
    `tags` JSON DEFAULT NULL,
    `metadata` JSON DEFAULT NULL,
    `is_active` TINYINT(1) DEFAULT 1,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX `idx_type` (`ioc_type`),
    INDEX `idx_value` (`ioc_value`(255)),
    INDEX `idx_active` (`is_active`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- API Integration Logs
-- -----------------------------------------------------
CREATE TABLE `api_logs` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `integration_id` INT UNSIGNED DEFAULT NULL,
    `endpoint` VARCHAR(500) NOT NULL,
    `method` VARCHAR(10) NOT NULL,
    `request_data` JSON DEFAULT NULL,
    `response_code` INT DEFAULT NULL,
    `response_data` JSON DEFAULT NULL,
    `duration_ms` INT DEFAULT NULL,
    `error_message` TEXT DEFAULT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`integration_id`) REFERENCES `integrations`(`id`) ON DELETE SET NULL,
    INDEX `idx_integration` (`integration_id`),
    INDEX `idx_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Notifications
-- -----------------------------------------------------
CREATE TABLE `notifications` (
    `id` INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `user_id` INT UNSIGNED NOT NULL,
    `type` ENUM('incident', 'task', 'escalation', 'sla_warning', 'system', 'integration') NOT NULL,
    `title` VARCHAR(255) NOT NULL,
    `message` TEXT,
    `link` VARCHAR(500) DEFAULT NULL,
    `is_read` TINYINT(1) DEFAULT 0,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (`user_id`) REFERENCES `users`(`id`) ON DELETE CASCADE,
    INDEX `idx_user` (`user_id`),
    INDEX `idx_read` (`is_read`),
    INDEX `idx_created` (`created_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- -----------------------------------------------------
-- Insert Default Data
-- -----------------------------------------------------

-- Default Admin User (password: admin123 - CHANGE IN PRODUCTION)
INSERT INTO `users` (`username`, `email`, `password_hash`, `full_name`, `role`) VALUES
('admin', 'admin@soc.local', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'Administrator', 'admin'),
('soc_manager', 'manager@soc.local', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'SOC Manager', 'soc_manager'),
('analyst1', 'analyst1@soc.local', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'Analyst T1', 'analyst_t1'),
('analyst2', 'analyst2@soc.local', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'Analyst T2', 'analyst_t2'),
('analyst3', 'analyst3@soc.local', '$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi', 'Analyst T3', 'analyst_t3');

-- Default KPIs
INSERT INTO `kpi_definitions` (`name`, `description`, `category`, `calculation_type`, `target_value`, `unit`) VALUES
('MTTD', 'Mean Time To Detect', 'Detection', 'average', 15, 'minutes'),
('MTTR', 'Mean Time To Respond', 'Response', 'average', 60, 'minutes'),
('MTTC', 'Mean Time To Contain', 'Containment', 'average', 120, 'minutes'),
('False Positive Rate', 'Percentage of false positives', 'Accuracy', 'percentage', 10, '%'),
('Incidents Closed', 'Total incidents closed this period', 'Volume', 'count', NULL, 'incidents'),
('SLA Compliance', 'Percentage of incidents within SLA', 'Performance', 'percentage', 95, '%'),
('Escalation Rate', 'Percentage of incidents escalated', 'Escalation', 'percentage', 20, '%');

SET FOREIGN_KEY_CHECKS = 1;
