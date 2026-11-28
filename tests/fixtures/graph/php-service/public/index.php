<?php
namespace App;

require_once __DIR__ . '/../src/Http/OrdersController.php';

use App\Http\OrdersController;
use App\Routing\Router;

$router = new Router();
$router->get('/orders/{id}', [OrdersController::class, 'index']);
$router->get('/run', 'OrdersController@run');

$router->run();
