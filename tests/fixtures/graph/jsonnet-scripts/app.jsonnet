local localFunction(value) = value;
local settings = import "./lib.libsonnet";
local message = importstr "./payload.txt";
local input = std.extVar("input");
{
  message: message,
  response: settings.helper(input),
  local_result: localFunction(1),
  missing: std.extVar("missing"),
}
