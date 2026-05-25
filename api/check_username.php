<?php
/**
 * api/check_username.php
 * Returns JSON whether a username is available.
 */
require_once __DIR__ . '/../php/config.php';
require_once __DIR__ . '/../php/security.php';
require_once __DIR__ . '/../php/db.php';

sendSecurityHeaders();
header('Content-Type: application/json');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$username = sanitiseInput($_GET['username'] ?? '');

if (!isValidUsername($username)) {
    echo json_encode(['available' => false, 'reason' => 'Invalid format']);
    exit;
}

$db   = getDB();
$stmt = $db->prepare('SELECT id FROM users WHERE username = :u LIMIT 1');
$stmt->execute([':u' => $username]);
$found = $stmt->fetch();

echo json_encode(['available' => !$found]);
