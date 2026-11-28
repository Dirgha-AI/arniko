<?php
namespace App;

use App\Api;

$routes = ['POST /dispatch' => 'Api@dispatch'];
Route::post('/dispatch', 'Api@dispatch');
