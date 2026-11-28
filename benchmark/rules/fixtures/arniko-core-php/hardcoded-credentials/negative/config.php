<?php
// The names of the settings this build reads. None of them is a secret.
const DB_PASSWORD_ENV = 'DB_PASSWORD';
const API_KEY_HEADER = 'X-Api-Key';
const ACCESS_KEY_ENV = 'AWS_ACCESS_KEY_ID';

$password = getenv(DB_PASSWORD_ENV);
