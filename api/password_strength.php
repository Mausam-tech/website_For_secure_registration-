<?php
/**
 * api/password_strength.php
 * Returns JSON strength analysis for a given password.
 * Called via fetch() from the front-end for real-time feedback.
 */
require_once __DIR__ . '/../php/config.php';
require_once __DIR__ . '/../php/security.php';
require_once __DIR__ . '/../php/password_utils.php';

sendSecurityHeaders();
header('Content-Type: application/json');

// Only allow POST
if ($_SERVER['REQUEST_METHOD'] !== 'POST') {
    http_response_code(405);
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$input    = json_decode(file_get_contents('php://input'), true);
$password = $input['password'] ?? ($_POST['password'] ?? '');

if (!is_string($password)) {
    echo json_encode(['error' => 'Invalid input']);
    exit;
}

// Limit length to prevent DoS
$password = mb_substr($password, 0, 256);

$result = analysePassword($password);
echo json_encode($result);
