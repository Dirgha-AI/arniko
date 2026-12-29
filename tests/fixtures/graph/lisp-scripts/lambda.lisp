(defun map-callback (items)
  (mapcar (lambda (item)
            (eval item))
          items))
