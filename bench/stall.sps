(import (chezscheme) (digest) (digest libcrypto))

(define arguments (command-line-arguments))
(define case-name (string->symbol (car arguments)))
(define seconds (string->number (cadr arguments)))

(define data (make-bytevector (* 100 1024 1024) 7))
(define same (and (eq? case-name 'compare) (bytevector-copy data)))
(define key (make-bytevector 32 9))
(define bare-md (evp-md-fetch 0 "SHA2-256" 0))

(define run-once
  (case case-name
    [(none) (lambda () (sleep (make-time 'time-duration 0 1)))]
    [(plain) (lambda ()
               (evp-digest (make-ftype-scheme-object-pointer data 0) (bytevector-length data)
                 (make-bytevector 32) 0 bare-md 0))]
    [(digest) (lambda () (digest sha256 data))]
    [(incremental) (lambda ()
                     (let ([c (make-digest-context sha256)])
                       (do ([i 0 (fx+ i 1048576)]) ((fx= i (bytevector-length data)))
                         (digest-update! c data i (fx+ i 1048576)))
                       (digest-final! c)))]
    [(hmac) (lambda () (hmac sha256 key data))]
    [(port) (lambda () (digest-port sha256 (open-bytevector-input-port data)))]
    [(compare) (lambda () (digest=? data same))]
    [(pbkdf2) (lambda () (pbkdf2 sha256 key key 1000000 32))]
    [else (errorf 'stall "no case ~s" case-name)]))

(define (now-ns)
  (let ([t (current-time 'time-monotonic)])
    (+ (* (time-second t) 1000000000) (time-nanosecond t))))

(define done? (box #f))
(define runs (box 0))
(define allocated (box #f))

(fork-thread
  (lambda ()
    (let loop ()
      (unless (unbox done?)
        (run-once)
        (set-box! runs (+ (unbox runs) 1))
        (loop)))))

;; A step that starts a collection waits until every other thread stops in
;; Scheme code or lets it collect, so the longest step is the longest wait
;; the case causes. The step keeps what it allocates, since at
;; optimize-level 3 Chez deletes an allocation whose value is unused.
(let ([end (+ (now-ns) (* seconds 1000000000))])
  (let loop ([longest 0] [steps 0])
    (if (< (now-ns) end)
        (let ([start (now-ns)])
          (set-box! allocated (make-bytevector 262144))
          (loop (max longest (- (now-ns) start)) (+ steps 1)))
        (begin
          (set-box! done? #t)
          (printf "~,2f ~a ~a\n" (/ longest 1e6) steps (unbox runs))))))
(exit 0)
