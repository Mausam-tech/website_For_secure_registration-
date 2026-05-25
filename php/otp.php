<?php
/**
 * otp.php – OTP generation, storage and verification
 * Business School of Nepal
 */
require_once __DIR__ . '/db.php';
require_once __DIR__ . '/mailer.php';

define('OTP_EXPIRY_MINUTES', 10);
define('OTP_LENGTH', 6);

/**
 * Generate a 6-digit OTP, store in DB, send to email.
 * Returns true on success, false on failure.
 */
function generateAndSendOTP(string $email, string $purpose): bool {

    $otp     = str_pad(random_int(0, 999999), OTP_LENGTH, '0', STR_PAD_LEFT);
    $expires = date('Y-m-d H:i:s', strtotime('+' . OTP_EXPIRY_MINUTES . ' minutes'));
    $hash    = password_hash($otp, PASSWORD_BCRYPT);

    // Store in DB
    $db = getDB();
    $db->prepare('DELETE FROM otp_tokens WHERE email = :e AND purpose = :p')
       ->execute([':e' => $email, ':p' => $purpose]);

    $db->prepare(
        'INSERT INTO otp_tokens (email, otp_hash, purpose, expires_at)
         VALUES (:e, :h, :p, :x)'
    )->execute([':e' => $email, ':h' => $hash, ':p' => $purpose, ':x' => $expires]);

    // Build email body
    $purposeLabel = match($purpose) {
        'register'         => 'account registration',
        'forgot_password'  => 'password reset',
        'password_change'  => 'password change',
        default            => 'verification',
    };

    $subject = 'Your Business School of Nepal Verification Code';
    $body    =
        "Hello,\r\n\r\n" .
        "Your verification code for {$purposeLabel} at Business School of Nepal is:\r\n\r\n" .
        "        {$otp}\r\n\r\n" .
        "This code expires in " . OTP_EXPIRY_MINUTES . " minutes.\r\n\r\n" .
        "Do not share this code with anyone.\r\n" .
        "If you did not request this, please ignore this email.\r\n\r\n" .
        "-- Business School of Nepal Security Team";

    // Attempt to send
    $sent = sendMail($email, $subject, $body);

    if (!$sent) {
        error_log("[OTP] Failed to send OTP email to: $email | Purpose: $purpose");
    }

    return $sent;
}

/**
 * Verify an OTP submitted by the user.
 */
function verifyOTP(string $email, string $otp, string $purpose): bool {
    $db   = getDB();
    $stmt = $db->prepare(
        'SELECT otp_hash, expires_at FROM otp_tokens
          WHERE email = :e AND purpose = :p
          ORDER BY created_at DESC LIMIT 1'
    );
    $stmt->execute([':e' => $email, ':p' => $purpose]);
    $row = $stmt->fetch();

    if (!$row) return false;

    // Check expiry
    if (new DateTime() > new DateTime($row['expires_at'])) {
        $db->prepare('DELETE FROM otp_tokens WHERE email = :e AND purpose = :p')
           ->execute([':e' => $email, ':p' => $purpose]);
        return false;
    }

    // Verify
    if (!password_verify($otp, $row['otp_hash'])) {
        return false;
    }

    // Delete used OTP
    $db->prepare('DELETE FROM otp_tokens WHERE email = :e AND purpose = :p')
       ->execute([':e' => $email, ':p' => $purpose]);

    return true;
}