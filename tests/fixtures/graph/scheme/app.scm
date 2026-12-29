(define-library (demo app)
  (export main run)
  (import (scheme base) (scheme process-context))
  (begin
    (define (run cmd)
      (system cmd))

    (define (literal)
      (system "ls -la"))

    (define (main)
      (let ((cmd (car (command-line))))
        (run cmd)
        (literal)))))
