local H = {}

function H.run(cmd)
  os.execute(cmd)
end

H["run"](arg[1])
