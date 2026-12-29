(defun repl ()
  (let ((line (read-line)))
    (eval line)))
(repl)
