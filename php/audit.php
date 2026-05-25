<?php
/**
 * audit.php  – Audit / activity logging helpers
 */
require_once __DIR__ . '/db.php';

/**
 * Write one row to audit_log.
 *
 * @param string   $event   Short event label, e.g. 'LOGIN_SUCCESS'
 * @param string   $detail  Human-readable detail
 * @param int|null $userId  NULL for unauthenticated events
 */
function auditLog(string $event, string $detail = '', ?int $userId = null): void {
    try {
        $db  = getDB();
        $ip  = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        $stmt = $db->prepare(
            'INSERT INTO audit_log (user_id, event, detail, ip_address)
             VALUES (:uid, :event, :detail, :ip)'
        );
        $stmt->execute([
            ':uid'    => $userId,
            ':event'  => substr($event,  0, 100),
            ':detail' => substr($detail, 0, 1000),
            ':ip'     => substr($ip,     0, 45),
        ]);
    } catch (PDOException $e) {
        error_log('auditLog failed: ' . $e->getMessage());
    }
}
