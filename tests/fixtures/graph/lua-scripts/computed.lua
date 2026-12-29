local H = {}

function H.run(cmd)
  os.execute(cmd)
end

local k = "run"
H[k](arg[1])
