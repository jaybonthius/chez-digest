;;; tests/data/cavp: NIST CAVP byte-oriented test vectors, US government works
;;; not subject to copyright, each .rsp file gzipped, from
;;; https://csrc.nist.gov/CSRC/media/Projects/Cryptographic-Algorithm-Validation-Program/documents/
;;;   shs/shabytetestvectors.zip
;;;     sha256 929ef80b7b3418aca026643f6f248815913b60e01741a44bba9e118067f4c9b8
;;;   sha3/sha-3bytetestvectors.zip
;;;     sha256 cd07701af2e47f5cc889d642528b4bf11f8b6eb55797c7307a96828ed8d8fc8c
;;;   sha3/shakebytetestvectors.zip
;;;     sha256 debfebc3157b3ceea002b84ca38476420389a3bf7e97dc5f53ea4689a16de4c7
;;;   mac/hmactestvectors.zip
;;;     sha256 418c3837d38f249d6668146bd0090db24dd3c02d2e6797e3de33860a387ae4bd

(import (chezscheme) (test) (digest) (vectors))

(define (cavp name) (read-rsp (string-append "tests/data/cavp/" name ".rsp.gz")))

(define (message group)
  (if (string=? (rsp-ref group "Len") "0")
      (make-bytevector 0)
      (hex->bytevector (rsp-ref group "Msg"))))

(define (bits->bytes text) (fxquotient (string->number text) 8))

(define (digest-in-pieces a bv seed)
  (let ([c (make-digest-context a)] [n (bytevector-length bv)])
    (let loop ([i 0] [k seed])
      (when (fx< i n)
        (let ([j (fxmin n (fx+ i k))])
          (digest-update! c bv i j)
          (loop j (fx+ (fxmodulo (fx* k 7) 131) 1)))))
    (digest-final! c)))

(define (digest-as-range a bv)
  (let* ([n (bytevector-length bv)] [padded (make-bytevector (fx+ n 37) #xa5)])
    (bytevector-copy! bv 0 padded 17 n)
    (digest a padded 17 (fx+ 17 n))))

(define (check-messages a name output-field)
  (let ([groups (cavp name)])
    (check (> (length groups) 60))
    (let loop ([groups groups] [seed 1])
      (unless (null? groups)
        (let* ([group (car groups)]
               [bv (message group)]
               [expected (hex->bytevector (rsp-ref group output-field))])
          (check-equal? expected (digest a bv))
          (check-equal? expected (digest-in-pieces a bv seed))
          (check-equal? expected (digest-as-range a bv))
          (loop (cdr groups) (fx+ (fxmodulo (fx* seed 13) 197) 1)))))))

;; SHAVS 6.4: each of the hundred checkpoints hashes the last three digests
;; joined, a thousand times over, starting from three copies of the seed.
(define (check-sha2-monte a name)
  (let* ([groups (cavp name)] [seed (hex->bytevector (rsp-ref (car groups) "Seed"))] [size (bytevector-length seed)])
    (check-equal? 100 (length (cdr groups)))
    (let loop ([checkpoints (cdr groups)] [seed seed])
      (unless (null? checkpoints)
        (let inner ([i 3] [m0 seed] [m1 seed] [m2 seed])
          (if (fx> i 1002)
              (begin
                (check-equal? (hex->bytevector (rsp-ref (car checkpoints) "MD")) m2)
                (loop (cdr checkpoints) m2))
              (let ([m (make-bytevector (fx* 3 size))])
                (bytevector-copy! m0 0 m 0 size)
                (bytevector-copy! m1 0 m size size)
                (bytevector-copy! m2 0 m (fx* 2 size) size)
                (inner (fx+ i 1) m1 m2 (digest a m)))))))))

;; SHA3VS 6.2.3: each checkpoint hashes the previous digest a thousand times.
(define (check-sha3-monte a name)
  (let ([groups (cavp name)])
    (check-equal? 100 (length (cdr groups)))
    (let loop ([checkpoints (cdr groups)] [md (hex->bytevector (rsp-ref (car groups) "Seed"))])
      (unless (null? checkpoints)
        (let ([md (let inner ([i 0] [md md])
                    (if (fx= i 1000) md (inner (fx+ i 1) (digest a md))))])
          (check-equal? (hex->bytevector (rsp-ref (car checkpoints) "MD")) md)
          (loop (cdr checkpoints) md))))))

;; SHA3VS 6.3.3: each SHAKE input is the leftmost 16 bytes of the previous
;; output, zero-padded, and each output's size comes from its last 16 bits.
(define (check-shake-monte make-shake name)
  (let* ([groups (cavp name)]
         [first (car groups)]
         [smallest (bits->bytes (rsp-ref first "Minimum Output Length (bits)"))]
         [largest (bits->bytes (rsp-ref first "Maximum Output Length (bits)"))]
         [span (fx+ (fx- largest smallest) 1)])
    (check-equal? 100 (length (cdr groups)))
    (let loop ([checkpoints (cdr groups)] [output (hex->bytevector (rsp-ref first "Msg"))] [size largest])
      (unless (null? checkpoints)
        (let inner ([i 0] [output output] [size size])
          (if (fx= i 1000)
              (let ([checkpoint (car checkpoints)])
                (check-equal? (bits->bytes (rsp-ref checkpoint "Outputlen")) (bytevector-length output))
                (check-equal? (hex->bytevector (rsp-ref checkpoint "Output")) output)
                (loop (cdr checkpoints) output size))
              (let ([input (make-bytevector 16 0)] [n (bytevector-length output)])
                (bytevector-copy! output 0 input 0 (fxmin 16 n))
                (let* ([output (digest (make-shake size) input)]
                       [n (bytevector-length output)]
                       [last16 (bytevector-u16-ref output (fx- n 2) (endianness big))])
                  (inner (fx+ i 1) output (fx+ smallest (fxmodulo last16 span)))))))))))

(define (check-variable-output make-shake name)
  (let ([groups (cavp name)])
    (check (> (length groups) 1000))
    (for-each
      (lambda (group)
        (let ([a (make-shake (bits->bytes (rsp-ref group "Outputlen")))]
              [bv (hex->bytevector (rsp-ref group "Msg"))]
              [expected (hex->bytevector (rsp-ref group "Output"))])
          (check-equal? expected (digest a bv))
          (check-equal? expected (digest-in-pieces a bv 5))))
      groups)))

(define sha2-files
  (list (cons sha1 "SHA1") (cons sha224 "SHA224") (cons sha256 "SHA256") (cons sha384 "SHA384")
        (cons sha512 "SHA512") (cons sha512/224 "SHA512_224") (cons sha512/256 "SHA512_256")))

(define sha3-files
  (list (cons sha3-224 "SHA3_224") (cons sha3-256 "SHA3_256") (cons sha3-384 "SHA3_384")
        (cons sha3-512 "SHA3_512")))

(test "SHA-1 and SHA-2 short and long messages"
  (for-each
    (lambda (entry)
      (check-messages (car entry) (string-append (cdr entry) "ShortMsg") "MD")
      (check-messages (car entry) (string-append (cdr entry) "LongMsg") "MD"))
    sha2-files))

(test "SHA-1 and SHA-2 Monte Carlo"
  (for-each (lambda (entry) (check-sha2-monte (car entry) (string-append (cdr entry) "Monte")))
    sha2-files))

(test "SHA-3 short and long messages"
  (for-each
    (lambda (entry)
      (check-messages (car entry) (string-append (cdr entry) "ShortMsg") "MD")
      (check-messages (car entry) (string-append (cdr entry) "LongMsg") "MD"))
    sha3-files))

(test "SHA-3 Monte Carlo"
  (for-each (lambda (entry) (check-sha3-monte (car entry) (string-append (cdr entry) "Monte")))
    sha3-files))

(test "SHAKE short and long messages"
  (check-messages (shake128 16) "SHAKE128ShortMsg" "Output")
  (check-messages (shake128 16) "SHAKE128LongMsg" "Output")
  (check-messages (shake256 32) "SHAKE256ShortMsg" "Output")
  (check-messages (shake256 32) "SHAKE256LongMsg" "Output"))

(test "SHAKE variable output"
  (check-variable-output shake128 "SHAKE128VariableOut")
  (check-variable-output shake256 "SHAKE256VariableOut"))

(test "SHAKE Monte Carlo"
  (check-shake-monte shake128 "SHAKE128Monte")
  (check-shake-monte shake256 "SHAKE256Monte"))

;; HMAC.rsp gives each tag truncated to Tlen bytes, under the digest size L.
(test "HMAC"
  (let ([groups (cavp "HMAC")]
        [by-size (list (cons "20" sha1) (cons "28" sha224) (cons "32" sha256) (cons "48" sha384)
                       (cons "64" sha512))])
    (check-equal? 1575 (length groups))
    (for-each
      (lambda (group)
        (let* ([a (cdr (assoc (rsp-ref group "L") by-size))]
               [key (hex->bytevector (rsp-ref group "Key"))]
               [bv (hex->bytevector (rsp-ref group "Msg"))]
               [expected (hex->bytevector (rsp-ref group "Mac"))]
               [n (string->number (rsp-ref group "Tlen"))])
          (check-equal? (string->number (rsp-ref group "Klen")) (bytevector-length key))
          (check-equal? expected (bytevector-prefix (hmac a key bv) n))
          (let ([c (make-hmac-context a key)])
            (digest-update! c bv 0 7)
            (digest-update! c bv 7 (bytevector-length bv))
            (check-equal? expected (bytevector-prefix (digest-final! c) n)))))
      groups)))
