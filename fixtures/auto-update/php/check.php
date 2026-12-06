<?php
require __DIR__ . '/vendor/autoload.php';

$process = new Symfony\Component\Process\Process([PHP_BINARY, '-v']);
$process->setTimeout(5);
if ($process->getTimeout() !== 5.0) {
    throw new RuntimeException('Unexpected process timeout');
}
echo "PHP dependency check passed\n";
