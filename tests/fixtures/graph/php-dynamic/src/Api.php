<?php
namespace App;

use App\Jobs\Worker;

$handler = 'App\\Jobs\\Worker::perform';
Route::post('/jobs', 'WorkerController@dispatch');

class WorkerController
{
    public function dispatch()
    {
        $callable = $_POST['job'];
        return call_user_func($callable, $_POST['payload']);
    }
}
