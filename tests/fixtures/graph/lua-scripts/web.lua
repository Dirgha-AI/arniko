local M = {}

function M.handle(req)
  local q = req.query
  os.execute("ls " .. q)
  local f = loadstring(q)
  return f
end

function M:save(path)
  local fh = io.open(path, "w")
  return fh
end
