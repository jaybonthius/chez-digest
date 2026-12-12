(library (resident)
  (export resident-bytes)
  (import (chezscheme))

  (define getpid
    (begin
      (load-shared-object #f)
      (foreign-procedure "getpid" () int)))

  ;; macOS has no /proc, so there ps reports the resident size, in KiB.
  (define (resident-bytes)
    (if (file-exists? "/proc/self/statm")
        (call-with-input-file "/proc/self/statm"
          (lambda (p)
            (read p)
            (* (read p) 4096)))
        (let-values ([(to from errors pid)
                      (open-process-ports (format "ps -o rss= -p ~a" (getpid))
                        (buffer-mode block) (native-transcoder))])
          (close-port to)
          (let ([kib (read from)])
            (close-port from)
            (close-port errors)
            (* kib 1024))))))
