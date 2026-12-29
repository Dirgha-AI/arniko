main <- function(input) {
  cmd <- paste("echo", input)
  system(cmd)
}

args <- commandArgs(trailingOnly = TRUE)
main(args[1])
