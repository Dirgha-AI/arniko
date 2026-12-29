local M = {}

function M.run(cmd)
  os.execute(cmd)
end

M.run(arg[1])
