<?php
define('MAIL_HOST',      'smtp.gmail.com');
define('MAIL_PORT',      587);
define('MAIL_USERNAME',  'mausham2298752@gmail.com');
define('MAIL_PASSWORD',  'lmcc izog erxh xbda'); // ← paste 16-char App Password (no spaces)
define('MAIL_FROM',      'mausham2298752@gmail.com');
define('MAIL_FROM_NAME', 'Business School of Nepal');

/**
 * Send email via Gmail SMTP using cURL
 *
 * @param string $to      Recipient email address
 * @param string $subject Email subject
 * @param string $body    Email body (plain text)
 * @return bool           true on success, false on failure
 */
function sendMail(string $to, string $subject, string $body): bool {

    // Build the raw email message
    $date     = date('r');
    $fromName = MAIL_FROM_NAME;
    $from     = MAIL_FROM;
    $boundary = md5(time());

    $rawEmail =
        "Date: {$date}\r\n" .
        "To: {$to}\r\n" .
        "From: {$fromName} <{$from}>\r\n" .
        "Subject: {$subject}\r\n" .
        "MIME-Version: 1.0\r\n" .
        "Content-Type: text/plain; charset=UTF-8\r\n" .
        "Content-Transfer-Encoding: 8bit\r\n" .
        "\r\n" .
        $body;

    // Write email to a temp file (cURL reads from file handle)
    $tmpFile = tempnam(sys_get_temp_dir(), 'mail_');
    file_put_contents($tmpFile, $rawEmail);
    $fh = fopen($tmpFile, 'r');

    $ch = curl_init();
    curl_setopt_array($ch, [
        CURLOPT_URL            => 'smtp://' . MAIL_HOST . ':' . MAIL_PORT,
        CURLOPT_MAIL_FROM      => '<' . MAIL_FROM . '>',
        CURLOPT_MAIL_RCPT      => ['<' . $to . '>'],
        CURLOPT_READDATA       => $fh,
        CURLOPT_UPLOAD         => true,
        CURLOPT_USE_SSL        => CURLUSESSL_ALL,
        CURLOPT_SSL_VERIFYPEER => false,
        CURLOPT_SSL_VERIFYHOST => false,
        CURLOPT_USERNAME       => MAIL_USERNAME,
        CURLOPT_PASSWORD       => MAIL_PASSWORD,
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 15,
        CURLOPT_VERBOSE        => false,
    ]);

    $result = curl_exec($ch);
    $error  = curl_error($ch);
    $code   = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    fclose($fh);
    unlink($tmpFile);

    if ($error) {
        error_log("sendMail cURL error: $error");
        return false;
    }

    return true;
}