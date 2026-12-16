(library (resident)
  (export resident-bytes-outside-heap peak-resident-bytes)
  (import (chezscheme))

  (define getpid
    (begin
      (load-shared-object #f)
      (foreign-procedure "getpid" () int)))

  (define getrusage (foreign-procedure "getrusage" (int u8*) int))

  (define rusage-self 0)

  ;; ru_maxrss follows two struct timevals; Linux counts it in KiB, macOS in
  ;; bytes.
  (define (peak-resident-bytes)
    (let ([usage (make-bytevector 256 0)])
      (getrusage rusage-self usage)
      (let ([peak (bytevector-s64-native-ref usage 32)])
        (if (file-exists? "/proc/self/status") (* 1024 peak) peak))))

  (define (status-kib name)
    (call-with-input-file "/proc/self/status"
      (lambda (p)
        (let loop ()
          (let ([line (get-line p)])
            (cond
              [(eof-object? line) (errorf 'resident-bytes "no ~a in /proc/self/status" name)]
              [(and (fx> (string-length line) (string-length name))
                    (string=? name (substring line 0 (string-length name))))
               (read (open-string-input-port (substring line (string-length name) (string-length line))))]
              [else (loop)]))))))

  ;; macOS has no /proc, so there ps reports the resident size, in KiB.
  (define (resident-bytes)
    (* 1024
       (if (file-exists? "/proc/self/status")
           (status-kib "VmRSS:")
           (let-values ([(to from errors pid)
                         (open-process-ports (format "ps -o rss= -p ~a" (getpid))
                           (buffer-mode block) (native-transcoder))])
             (close-port to)
             (let ([kib (read from)])
               (close-port from)
               (close-port errors)
               kib)))))

  ;; Chez's heap settles at a size that depends on what ran before, which
  ;; would hide or fake a leak of libcrypto's memory.
  (define (resident-bytes-outside-heap)
    (- (resident-bytes) (current-memory-bytes))))
