local lib = import 'lib.libsonnet';
local format(cmd) = 'sh -c ' + cmd;

{
  run: format(std.extVar('cmd')),
  parsed: std.parseJson(std.extVar('payload')),
  helper: lib.helper,
  literal: importstr 'static.txt',
}
