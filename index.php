<?php
/**
 * index.php – Entry point: redirect to dashboard or login
 */
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';

sendSecurityHeaders();

if (isAuthenticated()) {
    header('Location: ' . BASE_URL . '/dashboard.php');
} else {
    header('Location: ' . BASE_URL . '/login.php');
}
exit;
