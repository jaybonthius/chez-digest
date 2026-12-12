(import (chezscheme) (digest) (digest libcrypto))

(define arguments (command-line-arguments))
(define row (string->symbol (list-ref arguments 0)))
(define algorithm-name (string->symbol (list-ref arguments 1)))
(define path (list-ref arguments 2))
(define seconds (string->number (list-ref arguments 3)))

(define algorithm
  (cdr (assq algorithm-name
         `((md5 . ,md5) (sha1 . ,sha1) (sha224 . ,sha224) (sha256 . ,sha256) (sha384 . ,sha384)
           (sha512 . ,sha512) (sha512/224 . ,sha512/224) (sha512/256 . ,sha512/256)
           (sha3-224 . ,sha3-224) (sha3-256 . ,sha3-256) (sha3-384 . ,sha3-384)
           (sha3-512 . ,sha3-512) (shake128 . ,(shake128 32)) (shake256 . ,(shake256 64))
           (blake2b-512 . ,blake2b-512) (blake2s-256 . ,blake2s-256)))))

(define data (call-with-port (open-file-input-port path) get-bytevector-all))
(define size (bytevector-length data))
(define key (make-bytevector 32 7))
(define slice 1048576)

;; The binding at its barest: libcrypto's one-shot call on an algorithm
;; fetched once, with no argument checks.
(define bare-md (evp-md-fetch 0 "SHA2-256" 0))

(define (incremental)
  (let ([c (make-digest-context algorithm)])
    (let loop ([i 0])
      (when (fx< i size)
        (let ([j (fxmin size (fx+ i slice))])
          (digest-update! c data i j)
          (loop j))))
    (digest-final! c)))

(define run
  (case row
    [(one-shot) (lambda () (digest algorithm data))]
    [(incremental) incremental]
    [(port) (lambda () (digest-port algorithm (open-bytevector-input-port data)))]
    [(file) (lambda () (digest-file algorithm path))]
    [(hmac) (lambda () (hmac algorithm key data))]
    [(bare) (lambda ()
              (let ([out (make-bytevector 32)])
                (evp-digest (make-ftype-scheme-object-pointer data 0) size out 0 bare-md 0)
                out))]
    [else (errorf 'measure "no row ~s" row)]))

(define (now-ns)
  (let ([t (current-time 'time-monotonic)])
    (+ (* (time-second t) 1000000000) (time-nanosecond t))))

(run)
(collect)
(let ([budget (* seconds 1000000000)] [start (now-ns)])
  (let loop ([n 0])
    (let ([elapsed (- (now-ns) start)])
      (if (and (>= elapsed budget) (> n 0))
          (let ([ns (/ elapsed n)])
            (printf "~,1f ~,1f\n" (inexact ns) (inexact (/ (* size 1000) ns))))
          (begin (run) (loop (+ n 1)))))))
