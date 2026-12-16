(import (chezscheme) (test) (digest) (resident))

(define bv (make-bytevector 64 1))
(define key (make-bytevector 32 2))

;; Measured after the first fifth of the iterations and after all of them:
;; libcrypto's memory for the four fifths in between would be tens of
;; megabytes if any of it were kept.
(define (growth-over-a-million! thunk)
  (define (run! n)
    (do ([i 0 (fx+ i 1)]) ((fx= i n)) (thunk)))
  (run! 200000)
  (collect (collect-maximum-generation))
  (let ([before (resident-bytes-outside-heap)])
    (run! 800000)
    (collect (collect-maximum-generation))
    (- (resident-bytes-outside-heap) before)))

(define limit (* 4 1024 1024))

(define (check-flat thunk)
  (check-equal? '(#t) (list (< (growth-over-a-million! thunk) limit))))

(test "a million digest contexts made, used and finished"
  (check-flat (lambda () (let ([c (make-digest-context sha256)]) (digest-update! c bv) (digest-final! c)))))

(test "a million digest contexts made, used and dropped"
  (check-flat (lambda () (let ([c (make-digest-context sha256)]) (digest-update! c bv)))))

(test "a million copies dropped"
  (let ([c (make-digest-context sha3-256)])
    (digest-update! c bv)
    (check-flat (lambda () (digest-update! (digest-copy c) bv)))))

(test "a million HMAC contexts made, used and finished, and dropped"
  (check-flat (lambda () (let ([c (make-hmac-context sha256 key)]) (digest-update! c bv) (digest-final! c))))
  (check-flat (lambda () (let ([c (make-hmac-context sha512 key)]) (digest-update! c bv)))))

(test "a million one-shot calls"
  (check-flat (lambda () (digest sha256 bv)))
  (check-flat (lambda () (digest (shake128 32) bv)))
  (check-flat (lambda () (hmac sha256 key bv)))
  (check-flat (lambda () (hkdf sha256 key bv bv 32)))
  (check-flat (lambda () (pbkdf2 sha1 key bv 1 20))))
