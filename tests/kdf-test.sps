(import (chezscheme) (test) (digest) (vectors)
  (only (digest libcrypto) evp-md-fetch libcrypto-error-reason))

(define (pattern n seed)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (fxand (fx+ (fx* i 89) seed) #xff)))))

(define (join . bvs)
  (let ([out (make-bytevector (apply + (map bytevector-length bvs)))])
    (let loop ([bvs bvs] [at 0])
      (if (null? bvs)
          out
          (begin
            (bytevector-copy! (car bvs) 0 out at (bytevector-length (car bvs)))
            (loop (cdr bvs) (fx+ at (bytevector-length (car bvs)))))))))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

;; RFC 5869 section 2.3: T(i) = HMAC(PRK, T(i-1) | info | i), T(0) empty.
(define (expand-by-definition a prk info size)
  (let loop ([i 1] [previous (make-bytevector 0)] [okm (make-bytevector 0)])
    (if (fx>= (bytevector-length okm) size)
        (bytevector-prefix okm size)
        (let ([t (hmac a prk (join previous info (bytevector i)))])
          (loop (fx+ i 1) t (join okm t))))))

;; RFC 8018 section 5.2: block i is U_1 xor ... xor U_c, where
;; U_1 = PRF(P, S | INT(i)) and U_j = PRF(P, U_{j-1}).
(define (pbkdf2-by-definition a password salt iterations size)
  (define (block i)
    (let ([index (make-bytevector 4)])
      (bytevector-u32-set! index 0 i (endianness big))
      (let loop ([j 1] [u (hmac a password (join salt index))] [t (make-bytevector (digest-algorithm-size a) 0)])
        (let ([t (u8-list->bytevector (map fxxor (bytevector->u8-list t) (bytevector->u8-list u)))])
          (if (fx= j iterations)
              t
              (loop (fx+ j 1) (hmac a password u) t))))))
  (let loop ([i 1] [dk (make-bytevector 0)])
    (if (fx>= (bytevector-length dk) size)
        (bytevector-prefix dk size)
        (loop (fx+ i 1) (join dk (block i))))))

(define (sizes a)
  (let ([n (digest-algorithm-size a)])
    (list 1 (fx- n 1) n (fx+ n 1) (fx* 3 n))))

(test "HKDF-Extract is HMAC keyed with the salt, and an empty salt is HashLen zeros"
  (for-each
    (lambda (a)
      (let ([key (pattern 40 1)] [salt (pattern 13 2)])
        (check-equal? (hmac a salt key) (hkdf-extract a key salt))
        (check-equal? (hkdf-extract a key (make-bytevector (digest-algorithm-size a) 0))
          (hkdf-extract a key (make-bytevector 0)))))
    fixed-size-algorithms))

(test "HKDF-Expand and HKDF follow their definitions"
  (for-each
    (lambda (a)
      (let ([key (pattern 22 3)] [salt (pattern 16 4)] [info (pattern 10 5)])
        (for-each
          (lambda (size)
            (let ([prk (hkdf-extract a key salt)])
              (check-equal? (expand-by-definition a prk info size) (hkdf-expand a prk info size))
              (check-equal? (hkdf-expand a prk info size) (hkdf a key salt info size))))
          (cons (fx* 255 (digest-algorithm-size a)) (sizes a)))))
    fixed-size-algorithms))

(test "a pseudorandom key shorter than HashLen is used as given"
  (let ([prk (pattern 5 6)] [info (pattern 3 7)])
    (check-equal? (expand-by-definition sha256 prk info 40) (hkdf-expand sha256 prk info 40))))

;; RFC 5869 section 2.3 allows a size of 0, the empty string.
(test "HKDF's sizes run from 0 to 255 times HashLen"
  (for-each
    (lambda (a)
      (let ([limit (fx* 255 (digest-algorithm-size a))] [key (pattern 10 8)] [none (make-bytevector 0)])
        (check-equal? none (hkdf a key none none 0))
        (check-equal? none (hkdf-expand a key none 0))
        (check-equal? limit (bytevector-length (hkdf a key none none limit)))
        (check-raises (who-is? 'hkdf) (hkdf a key none none (fx+ limit 1)))
        (check-raises (who-is? 'hkdf-expand) (hkdf-expand a key none (fx+ limit 1)))
        (check-raises (who-is? 'hkdf) (hkdf a key none none -1))
        (check-raises (who-is? 'hkdf-expand) (hkdf-expand a key none 1.0))))
    fixed-size-algorithms))

(test "PBKDF2 follows its definition"
  (for-each
    (lambda (a)
      (for-each
        (lambda (iterations)
          (for-each
            (lambda (size)
              (let ([password (pattern 9 10)] [salt (pattern 8 11)])
                (check-equal? (pbkdf2-by-definition a password salt iterations size)
                  (pbkdf2 a password salt iterations size))))
            (sizes a)))
        '(1 2 3)))
    fixed-size-algorithms))

;; RFC 8018 has no lower bounds on the salt and password, unlike
;; SP 800-132.
(test "PBKDF2 with an empty password, an empty salt and one byte out"
  (let ([none (make-bytevector 0)])
    (for-each
      (lambda (a)
        (check-equal? (pbkdf2-by-definition a none none 1 1) (pbkdf2 a none none 1 1))
        (check-equal? (pbkdf2-by-definition a none none 2 33) (pbkdf2 a none none 2 33)))
      fixed-size-algorithms)))

(test "a shorter PBKDF2 key is a prefix of a longer one"
  (let ([long (pbkdf2 sha256 (pattern 5 1) (pattern 16 2) 100 200)])
    (for-each
      (lambda (size) (check-equal? (bytevector-prefix long size) (pbkdf2 sha256 (pattern 5 1) (pattern 16 2) 100 size)))
      '(1 31 32 33 64 199))))

;; RFC 5869 sets no limit on info; OpenSSL 3.0 refuses more than 32,768
;; bytes and later releases accept it.
(test "HKDF's info runs to 32,768 bytes"
  (let ([key (pattern 20 12)] [salt (pattern 16 13)] [info (pattern 32768 14)] [longer (pattern 32769 14)])
    (for-each
      (lambda (a)
        (let ([prk (hkdf-extract a key salt)])
          (check-equal? (expand-by-definition a prk info 40) (hkdf-expand a prk info 40))
          (check-equal? (expand-by-definition a prk info 40) (hkdf a key salt info 40))
          (check-raises (who-is? 'hkdf-expand) (hkdf-expand a prk longer 40))
          (check-raises (who-is? 'hkdf) (hkdf a key salt longer 40))))
      (list sha1 sha256 sha512))))

;; libcrypto's error queue is the thread's, shared with every other caller.
(test "a derivation starts with an empty error queue"
  (for-each
    (lambda (derive)
      (evp-md-fetch 0 "NO-SUCH-DIGEST" 0)
      (derive)
      (check-equal? #f (libcrypto-error-reason)))
    (list (lambda () (hkdf sha256 (pattern 5 1) (pattern 5 2) (pattern 5 3) 32))
          (lambda () (hkdf-extract sha256 (pattern 5 1) (pattern 5 2)))
          (lambda () (hkdf-expand sha256 (pattern 32 1) (pattern 5 3) 32))
          (lambda () (pbkdf2 sha256 (pattern 5 1) (pattern 5 2) 2 32)))))

;; RFC 8018 section 5.2: the iteration count is a positive integer and the
;; size at most (2^32 - 1) times the hash's size.
(test "PBKDF2's iteration and size limits"
  (let ([password (pattern 5 1)] [salt (pattern 16 2)])
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 password salt 0 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 password salt -1 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 password salt 1.0 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 password salt 1 0))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 password salt 1 -5))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 password salt 1 (+ (* (- (expt 2 32) 1) 32) 1)))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha1 password salt 1 (+ (* (- (expt 2 32) 1) 20) 1)))))

(test "SHAKE has no fixed size, so no HKDF or PBKDF2"
  (let ([bv (make-bytevector 16)])
    (check-raises (who-is? 'hkdf) (hkdf (shake128 32) bv bv bv 32))
    (check-raises (who-is? 'hkdf-extract) (hkdf-extract (shake256 32) bv bv))
    (check-raises (who-is? 'hkdf-expand) (hkdf-expand (shake256 32) bv bv 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 (shake128 32) bv bv 1 32))))

(test "bad arguments raise assertion violations naming the procedure"
  (let ([bv (make-bytevector 16)])
    (check-raises (who-is? 'hkdf) (hkdf 'sha256 bv bv bv 32))
    (check-raises (who-is? 'hkdf) (hkdf sha256 "key" bv bv 32))
    (check-raises (who-is? 'hkdf) (hkdf sha256 bv #f bv 32))
    (check-raises (who-is? 'hkdf) (hkdf sha256 bv bv "info" 32))
    (check-raises (who-is? 'hkdf-extract) (hkdf-extract sha256 bv '()))
    (check-raises (who-is? 'hkdf-expand) (hkdf-expand sha256 "prk" bv 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 "password" bv 1 32))
    (check-raises (who-is? 'pbkdf2) (pbkdf2 sha256 bv "salt" 1 32))))
