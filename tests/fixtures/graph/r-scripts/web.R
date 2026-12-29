run <- function(cmd) {
  system2("sh", c("-c", cmd))
  eval(cmd)
  readRDS(cmd)
  writeLines(cmd, "out.txt")
  download.file(cmd, "out")
  dbGetQuery(conn, cmd)
  file(cmd, open = "w")
  file(cmd, open = "r")
  base::system(cmd)
  obj$method(cmd)
  return(cmd)
}
