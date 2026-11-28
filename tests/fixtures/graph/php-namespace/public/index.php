<?php
namespace App;

use App\Http\Job;

Route::post('/job', 'Job@run');
