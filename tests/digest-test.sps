(import (chezscheme) (test) (digest) (vectors))

(define (pattern n)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (fxand (fx+ (fx* i 31) (fxsrl i 8)) #xff)))))

(define (bytevector-copy-range bv start end)
  (let ([copy (make-bytevector (fx- end start))])
    (bytevector-copy! bv start copy 0 (fx- end start))
    copy))

(define (bytevector-append a b)
  (let ([out (make-bytevector (fx+ (bytevector-length a) (bytevector-length b)))])
    (bytevector-copy! a 0 out 0 (bytevector-length a))
    (bytevector-copy! b 0 out (bytevector-length a) (bytevector-length b))
    out))

(define (digest-in-two a bv k)
  (let ([c (make-digest-context a)])
    (digest-update! c bv 0 k)
    (digest-update! c bv k (bytevector-length bv))
    (digest-final! c)))

(define (digest-bytewise a bv)
  (let ([c (make-digest-context a)])
    (do ([i 0 (fx+ i 1)]) ((fx= i (bytevector-length bv)) (digest-final! c))
      (digest-update! c bv i (fx+ i 1)))))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

;; FIPS 180-4 section 1, FIPS 202 sections 6.1 and 6.2, RFC 1321 and
;; RFC 7693 section 2.1 give each output and block size in bytes; a SHA-3
;; block is its rate.
(test "sizes"
  (for-each
    (lambda (entry)
      (let ([a (car entry)])
        (check-equal? (cadr entry) (digest-algorithm-size a))
        (check-equal? (caddr entry) (digest-algorithm-block-size a))
        (check-equal? (cadr entry) (bytevector-length (digest a (make-bytevector 0))))))
    (list (list md5 16 64) (list sha1 20 64) (list sha224 28 64) (list sha256 32 64)
          (list sha384 48 128) (list sha512 64 128) (list sha512/224 28 128)
          (list sha512/256 32 128) (list sha3-224 28 144) (list sha3-256 32 136)
          (list sha3-384 48 104) (list sha3-512 64 72) (list (shake128 0) 0 168)
          (list (shake128 100) 100 168) (list (shake256 7) 7 136) (list blake2b-512 64 128)
          (list blake2s-256 32 64))))

(test "names"
  (check-equal? '(md5 sha1 sha224 sha256 sha384 sha512 sha512/224 sha512/256 sha3-224 sha3-256
                  sha3-384 sha3-512 blake2b-512 blake2s-256 shake128 shake256)
    (map digest-algorithm-name all-algorithms))
  (check-equal? "#<digest-algorithm sha512/256>" (format "~s" sha512/256))
  (check-equal? "#<digest-algorithm shake128 32>" (format "~s" (shake128 32)))
  (check-equal? "#<digest-context sha256>" (format "~s" (make-digest-context sha256)))
  (check-equal? "#<digest-context hmac-sha256>" (format "~s" (make-hmac-context sha256 (make-bytevector 3)))))

(test "a context's algorithm"
  (check-equal? sha256 (digest-context-algorithm (make-digest-context sha256)))
  (check-equal? blake2s-256 (digest-context-algorithm (make-hmac-context blake2s-256 (make-bytevector 3))))
  (let ([c (make-digest-context (shake256 77))])
    (check-equal? 77 (digest-algorithm-size (digest-context-algorithm c)))
    (check-equal? 77 (digest-algorithm-size (digest-context-algorithm (digest-copy c)))))
  (check-raises (who-is? 'digest-context-algorithm) (digest-context-algorithm sha256)))

(test "algorithms and contexts are their own types"
  (for-each (lambda (a) (check (digest-algorithm? a)) (check (digest-algorithm-available? a)))
    all-algorithms)
  (check (not (digest-algorithm? 'sha256)))
  (check (not (digest-algorithm? (make-digest-context sha256))))
  (check (digest-context? (make-digest-context sha256)))
  (check (digest-context? (make-hmac-context sha256 (make-bytevector 0))))
  (check (not (digest-context? sha256))))

(test "a range is the bytes from start up to end"
  (let ([bv (pattern 300)])
    (for-each
      (lambda (a)
        (for-each
          (lambda (range)
            (let ([start (car range)] [end (cdr range)])
              (check-equal? (digest a (bytevector-copy-range bv start end)) (digest a bv start end))
              (let ([c (make-digest-context a)])
                (digest-update! c bv start end)
                (check-equal? (digest a bv start end) (digest-final! c)))))
          '((0 . 300) (0 . 0) (300 . 300) (17 . 17) (1 . 299) (0 . 1) (299 . 300) (64 . 192))))
      all-algorithms)
    (check-equal? (digest sha256 bv) (digest sha256 bv 0 300))
    (check-equal? (digest sha256 (make-bytevector 0)) (digest sha256 bv 5 5))))

;; Every split of every message up to three blocks and two bytes long, and
;; every message fed a byte at a time, gives the one-shot digest: this
;; covers updates that end before, at and after each block boundary, and
;; SHA-2's length padding spilling into an extra block.
(test "updates of every size around block boundaries"
  (for-each
    (lambda (a)
      (let ([longest (fx+ (fx* 3 (digest-algorithm-block-size a)) 2)])
        (do ([n 0 (fx+ n 1)]) ((fx> n longest))
          (let* ([bv (pattern n)] [expected (digest a bv)])
            (check-equal? expected (digest-bytewise a bv))
            (do ([k 0 (fx+ k 1)]) ((fx> k n))
              (check-equal? expected (digest-in-two a bv k)))))))
    all-algorithms))

;; Large calls let other threads collect, which takes another path into
;; libcrypto; both paths give one answer.
(test "inputs around and well past the size at which calls let others collect"
  (for-each
    (lambda (n)
      (let ([bv (pattern n)])
        (for-each
          (lambda (a)
            (let ([c (make-digest-context a)])
              (let loop ([i 0])
                (when (fx< i n)
                  (let ([j (fxmin n (fx+ i 1000))])
                    (digest-update! c bv i j)
                    (loop j))))
              (check-equal? (digest-final! c) (digest a bv))
              (check-equal? (digest a bv 1 n) (digest-in-two a (bytevector-copy-range bv 1 n) 0))))
          all-algorithms)))
    '(4095 4096 16383 16384 16385 65536 1048579)))

(test "a copy goes on from where its context was and the two diverge"
  (for-each
    (lambda (a)
      (let ([c (make-digest-context a)] [bv (pattern 500)])
        (digest-update! c bv 0 200)
        (let ([copy (digest-copy c)])
          (digest-update! c bv 200 500)
          (digest-update! copy (string->utf8 "elsewhere"))
          (let ([copy-of-copy (digest-copy copy)])
            (check-equal? (digest a bv) (digest-final! c))
            (let ([expected (digest a (bytevector-append (bytevector-copy-range bv 0 200)
                                        (string->utf8 "elsewhere")))])
              (check-equal? expected (digest-final! copy))
              (check-equal? expected (digest-final! copy-of-copy)))))))
    all-algorithms))

(test "a copy of a fresh context is fresh"
  (let ([c (make-digest-context sha256)])
    (check-equal? (digest sha256 (make-bytevector 0)) (digest-final! (digest-copy c)))))

(test "a finished context refuses further use"
  (for-each
    (lambda (c)
      (digest-final! c)
      (check-raises (who-is? 'digest-final!) (digest-final! c))
      (check-raises (who-is? 'digest-update!) (digest-update! c (make-bytevector 1)))
      (check-raises (who-is? 'digest-update!) (digest-update! c (make-bytevector 1) 0 1))
      (check-raises (who-is? 'digest-copy) (digest-copy c)))
    (list (make-digest-context sha256) (make-digest-context (shake128 10))
          (make-hmac-context sha256 (make-bytevector 4)))))

;; FIPS 202 section 6.2: SHAKE's output of d bits is the first d bits of
;; one output stream, so a shorter output is a prefix of a longer one.
(test "SHAKE output sizes"
  (let ([bv (string->utf8 "abc")])
    (check-equal? (make-bytevector 0) (digest (shake128 0) bv))
    (check-equal? (make-bytevector 0) (digest (shake256 0) bv))
    (for-each
      (lambda (make-shake)
        (let ([long (digest (make-shake 100000) bv)])
          (for-each
            (lambda (n)
              (check-equal? (bytevector-prefix long n) (digest (make-shake n) bv))
              (let ([c (make-digest-context (make-shake n))])
                (digest-update! c bv)
                (check-equal? (bytevector-prefix long n) (digest-final! c))))
            '(1 15 16 17 31 32 33 64 136 167 168 169 337 999 16383 16384 16385 99999))))
      (list shake128 shake256))
    (check-raises (who-is? 'shake128) (shake128 -1))
    (check-raises (who-is? 'shake256) (shake256 1.0))
    (check-raises (who-is? 'shake128) (shake128 (expt 2 64)))))

(test "bad arguments raise assertion violations naming the procedure"
  (let ([bv (make-bytevector 10)] [c (make-digest-context sha256)])
    (check-raises (who-is? 'digest) (digest 'sha256 bv))
    (check-raises (who-is? 'digest) (digest sha256 "text"))
    (check-raises (who-is? 'digest) (digest sha256 bv 5 4))
    (check-raises (who-is? 'digest) (digest sha256 bv 0 11))
    (check-raises (who-is? 'digest) (digest sha256 bv -1 5))
    (check-raises (who-is? 'digest) (digest sha256 bv 0.0 5))
    (check-raises (who-is? 'digest-algorithm-available?) (digest-algorithm-available? 'md5))
    (check-raises (who-is? 'make-digest-context) (make-digest-context #f))
    (check-raises (who-is? 'digest-update!) (digest-update! sha256 bv))
    (check-raises (who-is? 'digest-update!) (digest-update! c '(1 2)))
    (check-raises (who-is? 'digest-update!) (digest-update! c bv 3 11))
    (check-raises (who-is? 'digest-copy) (digest-copy sha256))
    (check-raises (who-is? 'digest-final!) (digest-final! bv))
    (check-equal? (digest sha256 (make-bytevector 0)) (digest-final! c))))
