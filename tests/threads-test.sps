(import (chezscheme) (test) (digest) (vectors) (resident))

(define (pattern n seed)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (fxand (fx+ (fx* i 13) seed) #xff)))))

(define (in-threads count thunk)
  (let* ([results (make-vector count)]
         [threads (map (lambda (i)
                         (fork-thread
                           (lambda () (vector-set! results i (guard (c [#t c]) (thunk))))))
                       (iota count))])
    (for-each thread-join threads)
    (vector->list results)))

;; A test that calls collect must first join every thread it forked: collect
;; raises while another thread is still active.
(define (while-collecting pause thunk)
  (let* ([stop? (box #f)]
         [collector (fork-thread
                      (lambda ()
                        (let loop ()
                          (unless (unbox stop?)
                            (collect-rendezvous)
                            (when pause (sleep pause))
                            (loop)))))])
    (dynamic-wind
      void
      thunk
      (lambda ()
        (set-box! stop? #t)
        (thread-join collector)))))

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
  (let ([expected (everything)])
    (check-equal? (make-list 8 expected)
      (while-collecting (make-time 'time-duration 1000000 0)
        (lambda ()
          (in-threads 8 (lambda () (do ([i 0 (fx+ i 1)] [r #f (everything)]) ((fx= i 5) r)))))))))

;; A step that starts a collection waits until every other thread stops in
;; Scheme code or lets it collect, then collects, so its wait is the step
;; less the collector's time; collecting the 96 MiB SHAKE outputs alone
;; takes over 100 ms on macOS. A step with no collection waited for none.
;; The step keeps what it allocates, since at optimize-level 3 Chez deletes
;; an allocation whose value is unused.
(define (time-ms t)
  (+ (* 1000 (time-second t)) (quotient (time-nanosecond t) 1000000)))

(define (longest-step-ms hash-once seconds)
  (let* ([done? (box #f)] [allocated (box #f)]
         [hasher (fork-thread
                   (lambda ()
                     (let loop ()
                       (unless (unbox done?)
                         (hash-once)
                         (loop)))))])
    (let ([end (+ (real-time) (* seconds 1000))])
      (let loop ([longest 0])
        (if (< (real-time) end)
            (let ([start (real-time)]
                  [collector-start (current-time 'time-collector-real)]
                  [count (collections)])
              (set-box! allocated (make-bytevector 262144))
              (loop
                (if (= count (collections))
                    longest
                    (max longest
                         (- (real-time) start
                            (time-ms (time-difference (current-time 'time-collector-real)
                                                      collector-start)))))))
            (begin
              (set-box! done? #t)
              (thread-join hasher)
              longest))))))

;; In a plain call, the SHA3-512 cases and the SHAKE outputs would hold
;; collections up past the bound: SHA3-512 takes 200 ms for 64 MiB of input
;; and SHAKE256 about 165 ms for 96 MiB of output.
(test "collections go on while a large input or output is hashed"
  (let* ([n (* 64 1024 1024)] [m (* 96 1024 1024)] [big (pattern n 3)] [key (pattern 32 4)]
         [same (bytevector-copy big)])
    (for-each
      (lambda (hash-once)
        (check-equal? '(#t) (list (< (longest-step-ms hash-once 1) 100))))
      (list (lambda () (digest sha256 big))
            (lambda () (digest sha3-512 big))
            (lambda () (digest (shake256 64) big))
            (lambda () (digest (shake256 m) key))
            (lambda () (let ([c (make-digest-context (shake256 m))]) (digest-update! c key) (digest-final! c)))
            (lambda () (hmac sha3-512 key big))
            (lambda () (let ([c (make-digest-context sha3-512)]) (digest-update! c big 1 n) (digest-final! c)))
            (lambda () (digest-port blake2b-512 (open-bytevector-input-port big)))
            (lambda () (digest=? big same))
            (lambda () (pbkdf2 sha256 key key 2000000 32))))))

;; On arm64 a compare-and-set fails without cause when the processor loses
;; its reservation, as a thread switch can make it do.
(test "one thread's updates never find its context in use, collecting all the while"
  (let ([bv (pattern 1000000 8)] [c (make-digest-context sha256)])
    (check-equal? #f
      (while-collecting #f
        (lambda ()
          (guard (e [(assertion-violation? e) (condition-message e)])
            (do ([i 0 (fx+ i 1)]) ((fx= i 1000000) #f)
              (digest-update! c bv i (fx+ i 1)))))))
    (check-equal? (digest sha256 bv) (digest-final! c))))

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
    (let ([before (bytes-outside-heap)])
      (do ([i 0 (fx+ i 1)]) ((fx= i 5)) (round!))
      (check-equal? '(#t) (list (< (- (bytes-outside-heap) before) (* 4 1024 1024)))))))

;; Freeing half a million HMAC contexts at once takes 80 ms, with every
;; other thread's collection waiting.
(test "a backlog of dropped contexts is freed a little at a time"
  (let ([key (pattern 32 7)])
    (let loop ([i 0] [kept '()])
      (when (fx< i 500000)
        (loop (fx+ i 1) (cons (make-hmac-context sha256 key) kept)))))
  (collect (collect-maximum-generation))
  (let ([start (real-time)])
    (make-digest-context sha256)
    (check-equal? '(#t) (list (< (- (real-time) start) 20)))))

(define (raised thunk)
  (guard (c [(assertion-violation? c) (list (condition-who c) (condition-message c))])
    (thunk)
    #f))

(define in-use "~s is in use by another thread")

;; SHA3-512 on 64 MiB keeps the first thread in one call for 200 ms; the
;; second thread tries the context 20 ms into it.
(test "a context in use on one thread raises on another, and is usable once it is free"
  (let* ([big (pattern (* 64 1024 1024) 6)] [c (make-digest-context sha3-512)]
         [started (box #f)] [finished (box #f)])
    (fork-thread
      (lambda ()
        (set-box! started #t)
        (set-box! finished (or (raised (lambda () (digest-update! c big))) 'updated))))
    (let wait () (unless (unbox started) (wait)))
    (sleep (make-time 'time-duration 20000000 0))
    (check-equal? (list 'digest-update! in-use) (raised (lambda () (digest-update! c big 0 0))))
    (check-equal? (list 'digest-copy in-use) (raised (lambda () (digest-copy c))))
    (check-equal? (list 'digest-final! in-use) (raised (lambda () (digest-final! c))))
    (let wait ()
      (unless (unbox finished)
        (sleep (make-time 'time-duration 1000000 0))
        (wait)))
    (check-equal? 'updated (unbox finished))
    (check-equal? '(digest-update! "~s to ~s is not a range of a bytevector of length ~s")
      (raised (lambda () (digest-update! c big 2 1))))
    (check-equal? (digest sha3-512 big) (digest-final! c))))
