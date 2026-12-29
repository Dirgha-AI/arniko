(ns demo.lib)

(defn helper [value]
  (clojure.java.shell/sh "bash" "-c" value))
