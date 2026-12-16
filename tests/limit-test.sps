(import (chezscheme) (test) (digest) (resident))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

;; libcrypto holds these lengths in a C int, which a longer one wraps.
(define int-limit (- (expt 2 31) 1))

(test "PBKDF2 sizes above libcrypto's limit raise before any work"
  (let ([small (bytevector 1 2 3)])
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha512 small small 1 (+ int-limit 1)))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha512 small small 1 (+ (expt 2 32) 64)))))

;; A collection would copy the 2 GiB key and double the test's memory,
;; which machines with 7 GB cannot spare; the peak stays near the key's size.
(test "keys and salts above libcrypto's limit raise before any copy"
  (parameterize ([collect-request-handler void])
    (let ([big (make-bytevector (+ int-limit 1) 1)] [small (bytevector 1 2 3)])
      (check-raises (who-is? 'hmac) (hmac sha256 big small))
      (check-raises (who-is? 'make-hmac-context) (make-hmac-context sha256 big))
      (check-raises (who-is? 'hkdf) (hkdf sha256 small big small 32))
      (check-raises (who-is? 'hkdf-extract) (hkdf-extract sha256 small big))
      (check-raises (who-is? 'hkdf-expand) (hkdf-expand sha256 big small 32))
      (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 big small 1 32))
      (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 small big 1 32))))
  (check-equal? '(#t) (list (< (peak-resident-bytes) (* 3 1024 1024 1024)))))
