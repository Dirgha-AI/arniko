items <- commandArgs(trailingOnly = TRUE)
lapply(items, function(item) system(item))
