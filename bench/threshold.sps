(import (chezscheme) (digest) (digest libcrypto))

(define md (evp-md-fetch 0 (car (command-line-arguments)) 0))
(define seconds (string->number (cadr (command-line-arguments))))

(define (plain data out)
  (evp-digest (make-ftype-scheme-object-pointer data 0) (bytevector-length data) out 0 md 0))

(define (collect-safe data out)
  (with-interrupts-disabled
    (lock-object data)
    (lock-object out)
    (let ([ok (evp-digest/collect-safe (object->reference-address data) (bytevector-length data)
                (object->reference-address out) 0 md 0)])
      (unlock-object out)
      (unlock-object data)
      ok)))

(define (now-ns)
  (let ([t (current-time 'time-monotonic)])
    (+ (* (time-second t) 1000000000) (time-nanosecond t))))

(define (ns-per-call call data)
  (let ([budget (* seconds 1000000000)] [start (now-ns)])
    (let loop ([n 0])
      (let ([elapsed (- (now-ns) start)])
        (if (and (>= elapsed budget) (> n 0))
            (inexact (/ elapsed n))
            (begin (call data (make-bytevector 64)) (loop (+ n 1))))))))

(for-each
  (lambda (size)
    (let ([data (make-bytevector size 3)])
      (collect)
      (printf "~a ~,1f ~,1f\n" size (ns-per-call plain data) (ns-per-call collect-safe data))))
  '(64 1024 2048 4096 8192 16384 32768 65536 131072))
