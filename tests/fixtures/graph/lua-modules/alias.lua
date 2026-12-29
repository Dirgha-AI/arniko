local H = {}

function H.run(cmd)
  os.execute(cmd)
end

local A = {}
A["H"] = H
A["H"]["run"](arg[1])
