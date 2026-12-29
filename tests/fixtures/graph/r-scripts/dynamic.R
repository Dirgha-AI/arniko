caller <- function(name, x) {
  get(name)(x)
  do.call(name, list(x))
  fns[[1]](x)
}
