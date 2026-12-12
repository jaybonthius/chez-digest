(import (chezscheme) (test) (digest) (vectors) (resident))

(define (pattern n seed)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (fxand (fx+ (fx* i 13) seed) #xff)))))

(define (in-threads count thunk)
  (let ([m (make-mutex)] [done (make-condition)] [results '()])
    (do ([i 0 (fx+ i 1)]) ((fx= i count))
      (fork-thread
        (lambda ()
          (let ([result (guard (c [#t c]) (thunk))])
            (with-mutex m
              (set! results (cons result results))
              (condition-signal done))))))
    (with-mutex m
      (let wait ()
        (unless (fx= (length results) count)
          (condition-wait done m)
          (wait))))
    results))

(define (everything)
  (let ([bv (pattern 70000 1)] [key (pattern 40 2)])
    (append
      (map (lambda (a) (digest a bv)) all-algorithms)
      (map (lambda (a) (hmac a key bv)) fixed-size-algorithms)
      (list (hkdf sha256 key key key 100) (pbkdf2 sha512 key key 1000 100)
            (let ([c (make-digest-context sha3-256)])
              (do ([i 0 (fx+ i 1000)]) ((fx>= i 70000)) (digest-update! c bv i (fx+ i 1000)))
              (digest-final! (digest-copy c)))))))

(test "threads sharing the algorithms agree with one thread, collecting all the while"
  (let ([expected (everything)] [stop? (box #f)])
    (fork-thread
      (lambda ()
        (let loop ()
          (unless (unbox stop?)
            (collect-rendezvous)
            (sleep (make-time 'time-duration 1000000 0))
            (loop)))))
    (let ([results (in-threads 8 (lambda () (do ([i 0 (fx+ i 1)] [r #f (everything)]) ((fx= i 5) r))))])
      (set-box! stop? #t)
      (check-equal? (make-list 8 expected) results))))

;; This thread allocates in steps and records its longest step, which
;; includes any wait for a collection, while another thread hashes a large
;; input over and over.
(define (longest-step-ms hash-once seconds)
  (let ([done? (box #f)] [finished (box #f)])
    (fork-thread
      (lambda ()
        (let loop ()
          (unless (unbox done?)
            (hash-once)
            (loop)))
        (set-box! finished #t)))
    (let ([end (+ (real-time) (* seconds 1000))])
      (let loop ([longest 0])
        (if (< (real-time) end)
            (let ([start (real-time)])
              (make-bytevector 262144)
              (loop (max longest (- (real-time) start))))
            (begin
              (set-box! done? #t)
              (let wait () (unless (unbox finished) (sleep (make-time 'time-duration 1000000 0)) (wait)))
              longest))))))

(test "collections go on while a large input is hashed"
  (let* ([big (pattern (* 64 1024 1024) 3)] [key (pattern 32 4)] [same (bytevector-copy big)])
    (for-each
      (lambda (hash-once)
        (check-equal? '(#t) (list (< (longest-step-ms hash-once 1) 100))))
      (list (lambda () (digest sha256 big))
            (lambda () (digest sha3-512 big))
            (lambda () (digest (shake256 64) big))
            (lambda () (hmac sha512 key big))
            (lambda () (let ([c (make-digest-context sha1)]) (digest-update! c big 1 (bytevector-length big)) (digest-final! c)))
            (lambda () (digest-port blake2b-512 (open-bytevector-input-port big)))
            (lambda () (digest=? big same))
            (lambda () (pbkdf2 sha256 key key 2000000 32))))))

;; The contexts are made on one thread and dropped when it ends; the main
;; thread frees them when it next makes a context. Each round's contexts
;; would take tens of megabytes more if they were not freed.
(test "contexts dropped on another thread are freed"
  (let ([bv (pattern 64 5)])
    (define (round!)
      (in-threads 1
        (lambda ()
          (let loop ([i 0] [kept '()])
            (if (fx= i 100000)
                (length kept)
                (let ([c (if (fx= 0 (fxand i 1)) (make-digest-context sha512) (make-hmac-context sha256 bv))])
                  (digest-update! c bv)
                  (loop (fx+ i 1) (cons c kept)))))))
      (collect (collect-maximum-generation))
      (digest-final! (make-digest-context sha256)))
    (round!)
    (round!)
    (let ([before (resident-bytes)])
      (do ([i 0 (fx+ i 1)]) ((fx= i 5)) (round!))
      (check-equal? '(#t) (list (< (- (resident-bytes) before) (* 20 1024 1024)))))))
