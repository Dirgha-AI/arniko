(ns demo.core
  (:require [clojure.java.shell :as sh]
            [demo.lib :refer [helper]]))

(defn run [cmd]
  (sh/sh "bash" "-c" cmd))

(defn -main [& args]
  (let [cmd (first args)]
    (run cmd)
    (helper cmd)))
