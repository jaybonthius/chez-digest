(library (resident)
  (export bytes-outside-heap peak-resident-bytes)
  (import (chezscheme))

  (define getrusage
    (begin
      (load-shared-object #f)
      (foreign-procedure "getrusage" (int u8*) int)))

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

  ;; Chez's heap settles at a size that depends on what ran before, which
  ;; would hide or fake a leak of libcrypto's memory. macOS's malloc keeps
  ;; pages it has freed resident, on Intel Macs tens of megabytes after a
  ;; million contexts, so there the measure is what malloc has handed out
  ;; and not had back: malloc_statistics_t's size_in_use, after an unsigned.
  (define (bytes-outside-heap)
    (if (file-exists? "/proc/self/status")
        (- (* 1024 (status-kib "VmRSS:")) (current-memory-bytes))
        (let ([stats (make-bytevector 32 0)])
          ((foreign-procedure "malloc_zone_statistics" (uptr u8*) void) 0 stats)
          (bytevector-u64-native-ref stats 8)))))
