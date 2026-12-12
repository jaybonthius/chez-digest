(import (chezscheme) (test) (digest))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

(define (flipped bv i)
  (let ([copy (bytevector-copy bv)])
    (bytevector-u8-set! copy i (fxxor 1 (bytevector-u8-ref copy i)))
    copy))

(test "equal contents, a difference at each position, and different lengths"
  (for-each
    (lambda (n)
      (let ([bv (make-bytevector n 7)])
        (check (digest=? bv (bytevector-copy bv)))
        (check (digest=? bv bv))
        (do ([i 0 (fx+ i 1)]) ((fx= i (fxmin n 70)))
          (check (not (digest=? bv (flipped bv i)))))
        (when (fx> n 0)
          (check (not (digest=? bv (flipped bv (fx- n 1)))))
          (check (not (digest=? bv (flipped bv (fxquotient n 2))))))
        (check (not (digest=? bv (make-bytevector (fx+ n 1) 7))))))
    '(0 1 20 32 64 16383 16384 16385 1000000)))

;; CRYPTO_memcmp reads every byte whatever it finds, where bytevector=?
;; stops at the first difference. The medians of many comparisons of 4 MiB
;; that differ in the first byte and in none are compared, so that one slow
;; run from another process's load cannot decide the result.
(test "the time does not depend on where the inputs differ"
  (let* ([n (* 4 1024 1024)] [a (make-bytevector n 1)] [same (make-bytevector n 1)] [early (flipped a 0)])
    (define (median-ns thunk)
      (let ([times (map (lambda (i)
                          (let ([start (current-time 'time-monotonic)])
                            (thunk)
                            (let ([d (time-difference (current-time 'time-monotonic) start)])
                              (+ (* (time-second d) 1000000000) (time-nanosecond d)))))
                        (iota 41))])
        (list-ref (sort < times) 20)))
    (let ([equal-ns (median-ns (lambda () (digest=? a same)))]
          [early-ns (median-ns (lambda () (digest=? a early)))])
      (check (< 1/2 (/ early-ns equal-ns) 2)))))

(test "bad arguments raise assertion violations naming the procedure"
  (check-raises (who-is? 'digest=?) (digest=? "abc" (make-bytevector 3)))
  (check-raises (who-is? 'digest=?) (digest=? (make-bytevector 3) '#(1 2 3))))
