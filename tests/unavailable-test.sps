;; make runs this file with unavailable-test.cnf, which loads OpenSSL's base
;; provider alone: it has no digests, MACs or KDFs.

(import (chezscheme) (test) (digest) (vectors))

(define (unavailable? who a)
  (lambda (c)
    (and (error? c) (not (assertion-violation? c))
         (eq? who (condition-who c))
         (memq a (condition-irritants c))
         #t)))

(test "the library loads and says which algorithms it lacks"
  (for-each (lambda (a) (check (not (digest-algorithm-available? a)))) all-algorithms))

(test "an algorithm the loaded libcrypto lacks raises an error where it is used"
  (let ([bv (make-bytevector 16 1)])
    (for-each
      (lambda (a)
        (check-raises (unavailable? 'digest a) (digest a bv))
        (check-raises (unavailable? 'digest-port a) (digest-port a (open-bytevector-input-port bv)))
        (check-raises (unavailable? 'digest-file a) (digest-file a "/dev/null"))
        (check-raises (unavailable? 'make-digest-context a) (make-digest-context a)))
      all-algorithms)
    (for-each
      (lambda (a)
        (check-raises (unavailable? 'hmac a) (hmac a bv bv))
        (check-raises (unavailable? 'make-hmac-context a) (make-hmac-context a bv))
        (check-raises (unavailable? 'hkdf a) (hkdf a bv bv bv 16))
        (check-raises (unavailable? 'hkdf-extract a) (hkdf-extract a bv bv))
        (check-raises (unavailable? 'hkdf-expand a) (hkdf-expand a bv bv 16))
        (check-raises (unavailable? 'pbkdf2 a) (pbkdf2 a bv bv 1 16)))
      fixed-size-algorithms)))

(test "the comparison needs no algorithm"
  (check (digest=? (bytevector 1 2 3) (bytevector 1 2 3)))
  (check (not (digest=? (bytevector 1 2 3) (bytevector 1 2 4)))))
