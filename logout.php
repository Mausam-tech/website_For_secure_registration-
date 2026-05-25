<?php
/**
 * logout.php – Destroy session and redirect to login
 */
require_once __DIR__ . '/php/config.php';
require_once __DIR__ . '/php/security.php';
require_once __DIR__ . '/php/auth.php';

sendSecurityHeaders();

if (isAuthenticated()) {
    logoutUser();
}

header('Location: ' . BASE_URL . '/login.php');
exit;
