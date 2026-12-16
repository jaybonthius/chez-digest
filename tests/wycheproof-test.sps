;;; tests/data/wycheproof: testvectors_v1/ of https://github.com/C2SP/wycheproof
;;; at c0cfeee0654850a5f407628a00381e6e685227cd, each file gzipped; Apache-2.0,
;;; tests/data/wycheproof/LICENSE.

(import (chezscheme) (test) (digest) (vectors))

(define (wycheproof name)
  (read-json (string-append "tests/data/wycheproof/" name "_test.json.gz")))

(define (cases file)
  (apply append
    (map (lambda (group) (map (lambda (item) (cons group item)) (json-ref group "tests")))
         (json-ref file "testGroups"))))

(define (field entry name) (json-ref (cdr entry) name))
(define (group-field entry name) (json-ref (car entry) name))
(define (bytes entry name) (hex->bytevector (field entry name)))
(define (valid? entry) (string=? (field entry "result") "valid"))

;; An invalid case's tag differs from the HMAC, so a check against it fails.
(test "HMAC"
  (for-each
    (lambda (entry)
      (let* ([file (wycheproof (car entry))]
             [a (cdr entry)])
        (check (> (length (cases file)) 160))
        (check-equal? (json-ref file "numberOfTests") (length (cases file)))
        (for-each
          (lambda (item)
            (let* ([tag (bytes item "tag")]
                   [computed (hmac a (bytes item "key") (bytes item "msg"))]
                   [truncated (bytevector-prefix computed (fxquotient (group-field item "tagSize") 8))])
              (check-equal? (valid? item) (digest=? tag truncated))))
          (cases file))))
    (list (cons "hmac_sha1" sha1) (cons "hmac_sha224" sha224) (cons "hmac_sha256" sha256)
          (cons "hmac_sha384" sha384) (cons "hmac_sha512" sha512)
          (cons "hmac_sha512_224" sha512/224) (cons "hmac_sha512_256" sha512/256)
          (cons "hmac_sha3_224" sha3-224) (cons "hmac_sha3_256" sha3-256)
          (cons "hmac_sha3_384" sha3-384) (cons "hmac_sha3_512" sha3-512))))

;; The invalid cases ask for more than 255 times the hash's size.
(test "HKDF"
  (for-each
    (lambda (entry)
      (let* ([file (wycheproof (car entry))] [a (cdr entry)])
        (check (> (length (cases file)) 80))
        (check-equal? (json-ref file "numberOfTests") (length (cases file)))
        (for-each
          (lambda (item)
            (let ([key (bytes item "ikm")] [salt (bytes item "salt")] [info (bytes item "info")]
                  [size (field item "size")])
              (if (valid? item)
                  (check-equal? (bytes item "okm") (hkdf a key salt info size))
                  (begin
                    (check (> size (* 255 (digest-algorithm-size a))))
                    (check-raises assertion-violation? (hkdf a key salt info size))))))
          (cases file))))
    (list (cons "hkdf_sha1" sha1) (cons "hkdf_sha256" sha256) (cons "hkdf_sha384" sha384)
          (cons "hkdf_sha512" sha512))))

(test "PBKDF2"
  (for-each
    (lambda (entry)
      (let* ([file (wycheproof (car entry))] [a (cdr entry)])
        (check (> (length (cases file)) 50))
        (check-equal? (json-ref file "numberOfTests") (length (cases file)))
        (for-each
          (lambda (item)
            (check (valid? item))
            (check-equal? (bytes item "dk")
              (pbkdf2 a (bytes item "password") (bytes item "salt") (field item "iterationCount")
                (field item "dkLen"))))
          (cases file))))
    (list (cons "pbkdf2_hmacsha1" sha1) (cons "pbkdf2_hmacsha224" sha224)
          (cons "pbkdf2_hmacsha256" sha256) (cons "pbkdf2_hmacsha384" sha384)
          (cons "pbkdf2_hmacsha512" sha512))))
