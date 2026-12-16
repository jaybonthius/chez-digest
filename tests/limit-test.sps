(import (chezscheme) (test) (digest))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

;; libcrypto holds these lengths in a C int, which a longer one wraps.
(define int-limit (- (expt 2 31) 1))

(test "PBKDF2 sizes above libcrypto's limit raise before any work"
  (let ([small (bytevector 1 2 3)])
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha512 small small 1 (+ int-limit 1)))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha512 small small 1 (+ (expt 2 32) 64)))))

(test "keys and salts above libcrypto's limit raise, and a key at it is used"
  (let ([big (make-bytevector (+ int-limit 1) 1)] [small (bytevector 1 2 3)])
    (check-raises (who-is? 'hmac) (hmac sha256 big small))
    (check-raises (who-is? 'make-hmac-context) (make-hmac-context sha256 big))
    (check-raises (who-is? 'hkdf) (hkdf sha256 small big small 32))
    (check-raises (who-is? 'hkdf-extract) (hkdf-extract sha256 small big))
    (check-raises (who-is? 'hkdf-expand) (hkdf-expand sha256 big small 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 big small 1 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 small big 1 32))
    (let ([at-limit (bytevector-truncate! big int-limit)])
      (check-equal? (hmac sha256 (digest sha256 at-limit) small) (hmac sha256 at-limit small)))))
