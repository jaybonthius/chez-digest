(import (chezscheme) (test) (digest) (vectors))

(define (pattern n seed)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (fxand (fx+ (fx* i 167) seed) #xff)))))

(define (join . bvs)
  (let ([out (make-bytevector (apply + (map bytevector-length bvs)))])
    (let loop ([bvs bvs] [at 0])
      (if (null? bvs)
          out
          (begin
            (bytevector-copy! (car bvs) 0 out at (bytevector-length (car bvs)))
            (loop (cdr bvs) (fx+ at (bytevector-length (car bvs)))))))))

(define (xor-pad key size byte)
  (let ([out (make-bytevector size byte)])
    (do ([i 0 (fx+ i 1)]) ((fx= i (bytevector-length key)) out)
      (bytevector-u8-set! out i (fxxor byte (bytevector-u8-ref key i))))))

;; RFC 2104 section 2: a key longer than the block is hashed first, then
;; zero-padded to the block; the tag is H(K xor opad, H(K xor ipad, text)).
(define (hmac-by-definition a key text)
  (let* ([b (digest-algorithm-block-size a)]
         [key (if (fx> (bytevector-length key) b) (digest a key) key)])
    (digest a (join (xor-pad key b #x5c) (digest a (join (xor-pad key b #x36) text))))))

(define (string-search part text)
  (let ([n (string-length part)] [m (string-length text)])
    (let loop ([i 0])
      (and (fx<= (fx+ i n) m)
           (or (string=? part (substring text i (fx+ i n))) (loop (fx+ i 1)))))))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

(define (key-sizes a)
  (let ([b (digest-algorithm-block-size a)])
    (list 0 1 (digest-algorithm-size a) (fx- b 1) b (fx+ b 1) (fx* 2 b) 1000)))

(test "keys shorter than, equal to and longer than the block, for every fixed-size algorithm"
  (for-each
    (lambda (a)
      (for-each
        (lambda (key-size)
          (let ([key (pattern key-size 3)])
            (for-each
              (lambda (text-size)
                (let ([text (pattern text-size 11)])
                  (check-equal? (hmac-by-definition a key text) (hmac a key text))))
              '(0 1 55 64 200))))
        (key-sizes a)))
    fixed-size-algorithms))

(test "a key up to the block is the same key zero-padded to the block"
  (for-each
    (lambda (a)
      (let ([key (pattern 10 5)] [text (pattern 30 7)] [b (digest-algorithm-block-size a)])
        (check-equal? (hmac a key text) (hmac a (join key (make-bytevector (fx- b 10) 0)) text))))
    fixed-size-algorithms))

(test "a key longer than the block is its digest"
  (for-each
    (lambda (a)
      (let ([key (pattern (fx+ (digest-algorithm-block-size a) 1) 5)] [text (pattern 30 7)])
        (check-equal? (hmac a key text) (hmac a (digest a key) text))))
    fixed-size-algorithms))

(test "a context in pieces, a range and a copy agree with one call"
  (for-each
    (lambda (a)
      (let* ([key (pattern 20 1)] [text (pattern 700 2)] [expected (hmac a key text)])
        (check-equal? (hmac a key (pattern 50 2)) (hmac a key text 0 50))
        (check-equal? (hmac a key (make-bytevector 0)) (hmac a key text 700 700))
        (let ([c (make-hmac-context a key)])
          (let loop ([i 0] [k 1])
            (when (fx< i 300)
              (let ([j (fxmin 300 (fx+ i k))])
                (digest-update! c text i j)
                (loop j (fx+ k 1)))))
          (let ([copy (digest-copy c)])
            (digest-update! c text 300 700)
            (check-equal? expected (digest-final! c))
            (digest-update! copy (string->utf8 "x"))
            (check-equal? (hmac a key (join (pattern 300 2) (string->utf8 "x"))) (digest-final! copy))))))
    fixed-size-algorithms))

(test "large inputs, through calls that let other threads collect"
  (let ([key (pattern 32 9)])
    (for-each
      (lambda (n)
        (let ([text (pattern n 4)])
          (for-each
            (lambda (a)
              (let ([c (make-hmac-context a key)])
                (let loop ([i 0])
                  (when (fx< i n)
                    (digest-update! c text i (fxmin n (fx+ i 999)))
                    (loop (fxmin n (fx+ i 999)))))
                (check-equal? (digest-final! c) (hmac a key text))))
            (list sha1 sha256 sha512 sha3-256 blake2s-256))))
      '(16383 16384 16385 1048576))))

(test "a large key"
  (let ([key (pattern 100000 13)] [text (string->utf8 "abc")])
    (check-equal? (hmac-by-definition sha256 key text) (hmac sha256 key text))))

(test "SHAKE has no fixed size, so no HMAC"
  (check-raises (who-is? 'hmac) (hmac (shake128 32) (make-bytevector 16) (make-bytevector 3)))
  (check-raises (who-is? 'make-hmac-context) (make-hmac-context (shake256 64) (make-bytevector 16))))

(test "a key is never written into an error"
  (let ([c (guard (c [#t c]) (hmac sha256 "hunter2-secret" (make-bytevector 3)))])
    (check (assertion-violation? c))
    (check (not (string-search "hunter2" (call-with-string-output-port (lambda (p) (display-condition c p))))))))

(test "bad arguments raise assertion violations naming the procedure"
  (let ([key (make-bytevector 4)] [bv (make-bytevector 10)])
    (check-raises (who-is? 'hmac) (hmac 'sha256 key bv))
    (check-raises (who-is? 'hmac) (hmac sha256 key "text"))
    (check-raises (who-is? 'hmac) (hmac sha256 key bv 2 1))
    (check-raises (who-is? 'make-hmac-context) (make-hmac-context sha256 '(1 2)))
    (check-raises (who-is? 'make-hmac-context) (make-hmac-context "sha256" key))))
