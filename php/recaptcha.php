<?php
/**
 * recaptcha.php – Google reCAPTCHA v3 verification
 * Business School of Nepal
 */
require_once __DIR__ . '/config.php';

define('CAPTCHA_ENABLED', true);

function verifyRecaptcha(string $token, string $action = 'submit'): array {

    if (!CAPTCHA_ENABLED) {
        return ['success' => true, 'score' => 1.0, 'error' => ''];
    }

    if (empty(trim($token))) {
        return ['success' => false, 'score' => 0.0, 'error' => 'No reCAPTCHA token provided.'];
    }

    $secretKey = '6LchhpwsAAAAAK5D7KXwetTEaElK1XjaDYHZZIpM';

    $ch = curl_init('https://www.google.com/recaptcha/api/siteverify');
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_POST           => true,
        CURLOPT_POSTFIELDS     => [
            'secret'   => $secretKey,
            'response' => $token,
            'remoteip' => $_SERVER['REMOTE_ADDR'] ?? '',
        ],
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_SSL_VERIFYPEER => false,
    ]);
    $raw = curl_exec($ch);
    curl_close($ch);

    if (!$raw) {
        return ['success' => true, 'score' => 0.5, 'error' => ''];
    }

    $data  = json_decode($raw, true);
    $score = (float)($data['score'] ?? 0.0);

    if (!empty($data['success']) && $score >= 0.5) {
        return ['success' => true, 'score' => $score, 'error' => ''];
    }

    return [
        'success' => false,
        'score'   => $score,
        'error'   => implode(', ', $data['error-codes'] ?? ['unknown']),
    ];
}