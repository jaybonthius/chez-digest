(import (chezscheme) (test) (digest) (vectors))

(define (pattern n)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (fxand (fx* i 251) #xff)))))

(define (who-is? who)
  (lambda (c) (and (assertion-violation? c) (who-condition? c) (eq? who (condition-who c)))))

(define (open-trickling-port bv)
  (let ([at 0] [k 0])
    (make-custom-binary-input-port "trickle"
      (lambda (target start count)
        (set! k (fx+ (fxmodulo k 7) 1))
        (let ([n (fxmin count k (fx- (bytevector-length bv) at))])
          (bytevector-copy! bv at target start n)
          (set! at (fx+ at n))
          n))
      #f #f #f)))

(define temporary-directory (or (getenv "TMPDIR") "/tmp"))

(define (call-with-temporary-file bv proc)
  (let ([path (let ([t (current-time)])
                (format "~a/chez-digest-test-~a-~a" temporary-directory (time-second t) (time-nanosecond t)))])
    (call-with-port (open-file-output-port path) (lambda (p) (put-bytevector p bv)))
    (dynamic-wind void (lambda () (proc path)) (lambda () (delete-file path)))))

(define sizes '(0 1 4095 65535 65536 65537 196613 786437))

(test "a port's bytes to its end"
  (for-each
    (lambda (n)
      (let ([bv (pattern n)])
        (for-each
          (lambda (a)
            (check-equal? (digest a bv) (digest-port a (open-bytevector-input-port bv))))
          (list sha256 sha3-512 (shake128 77) blake2s-256))))
    sizes))

(test "a port that returns short reads"
  (for-each
    (lambda (n)
      (let ([bv (pattern n)])
        (check-equal? (digest sha256 bv) (digest-port sha256 (open-trickling-port bv)))))
    '(0 1 2 7 8 64 1000 100003)))

(test "the rest of a port read partway, and a port at its end"
  (let* ([bv (pattern 1000)] [port (open-bytevector-input-port bv)])
    (get-bytevector-n port 300)
    (check-equal? (digest sha1 bv 300 1000) (digest-port sha1 port))
    (check-equal? (digest sha1 (make-bytevector 0)) (digest-port sha1 port))))

(test "a file"
  (for-each
    (lambda (n)
      (let ([bv (pattern n)])
        (call-with-temporary-file bv
          (lambda (path)
            (check-equal? (digest sha512 bv) (digest-file sha512 path))
            (check-equal? (digest md5 bv) (call-with-port (open-file-input-port path)
                                            (lambda (port) (digest-port md5 port))))))))
    sizes))

(test "digest-file closes the file"
  (let ([open-descriptors (lambda () (length (directory-list "/dev/fd")))])
    (call-with-temporary-file (pattern 5000)
      (lambda (path)
        (let ([before (open-descriptors)])
          (do ([i 0 (fx+ i 1)]) ((fx= i 200)) (digest-file sha256 path))
          (check-equal? before (open-descriptors)))))))

(test "a missing file raises an i/o error"
  (check-raises i/o-file-does-not-exist-error?
    (digest-file sha256 (string-append temporary-directory "/chez-digest-no-such-file"))))

(test "bad arguments raise assertion violations naming the procedure"
  (check-raises (who-is? 'digest-port) (digest-port sha256 (open-string-input-port "text")))
  (check-raises (who-is? 'digest-port) (digest-port sha256 (let-values ([(port extract) (open-bytevector-output-port)]) port)))
  (check-raises (who-is? 'digest-port) (digest-port 'sha256 (open-bytevector-input-port (pattern 3))))
  (check-raises (who-is? 'digest-port)
    (digest-port sha256 (let ([port (open-bytevector-input-port (pattern 3))]) (close-port port) port)))
  (check-raises (who-is? 'digest-file) (digest-file sha256 'path))
  (check-raises (who-is? 'digest-file) (digest-file #f "/dev/null")))
