<?php
// Maps the algorithm name an old client sends onto the only one this build
// accepts. The withdrawn names are refused rather than used.
function hashFor(string $name): string
{
    switch ($name) {
        case 'MD5':
        case 'SHA1':
            throw new InvalidArgumentException('withdrawn digest: use SHA-256');
        case 'SHA256':
            return 'sha256';
        default:
            throw new InvalidArgumentException('unsupported digest');
    }
}
