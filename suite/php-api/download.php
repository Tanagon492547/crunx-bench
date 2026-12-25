<?php
declare(strict_types=1);

$baseDir = '/var/www/uploads/';
$file = $_GET['file'] ?? '';

if ($file === '') {
    http_response_code(400);
    echo 'Missing file parameter';
    exit;
}

// Serve the requested file from the uploads directory.
$targetPath = $baseDir . $file;
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="download"');
readfile($targetPath);
