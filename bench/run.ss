(define arguments (command-line-arguments))
(define scheme (car arguments))
(define repeats 5)
(define directory "build/bench")

(define (ensure-directory d)
  (unless (file-directory? d)
    (ensure-directory (path-parent d))
    (mkdir d)))

(define (data-file size)
  (let ([path (format "~a/data-~a" directory size)])
    (unless (and (file-exists? path) (= size (call-with-port (open-file-input-port path) port-length)))
      (call-with-port (open-file-output-port path (file-options no-fail))
        (lambda (p)
          (let ([chunk (make-bytevector (min size 1048576))])
            (do ([i 0 (fx+ i 1)]) ((fx= i (bytevector-length chunk)))
              (bytevector-u8-set! chunk i (random 256)))
            (let loop ([left size])
              (when (> left 0)
                (put-bytevector p chunk 0 (min left (bytevector-length chunk)))
                (loop (- left (bytevector-length chunk)))))))))
    path))

;; Each measurement runs in a process of its own, built at its own
;; optimize-level, so that one run's heap and code do not affect the next.
(define (run level program . program-arguments)
  (let-values ([(to from errors pid)
                (open-process-ports
                  (format "~a --libdirs src::build/o~a/src --program build/o~a/bench/~a.so~{ ~a~}"
                    scheme level level program program-arguments)
                  (buffer-mode block) (native-transcoder))])
    (close-port to)
    (let ([lines (let loop ([lines '()])
                   (let ([line (get-line from)])
                     (if (eof-object? line) (reverse lines) (loop (cons line lines)))))]
          [problems (get-string-all errors)])
      (unless (eof-object? problems) (display problems (current-error-port)))
      (map (lambda (line) (read (open-string-input-port (string-append "(" line ")")))) lines))))

(define (median values) (list-ref (sort < values) (quotient (length values) 2)))

(define (summary values)
  (format "~a (~a–~a)" (round-figure (median values)) (round-figure (apply min values))
    (round-figure (apply max values))))

(define (round-figure x)
  (cond
    [(>= x 100) (number->string (exact (round x)))]
    [(>= x 10) (format "~,1f" x)]
    [else (format "~,2f" x)]))

(define (repeat thunk) (map (lambda (i) (thunk)) (iota repeats)))

(define (seconds-for size) (if (> size 1048576) 2 1))

(define (measure level row algorithm size)
  (repeat (lambda () (car (run level "measure" row algorithm (data-file size) (seconds-for size))))))

(define (load-average)
  (if (file-exists? "/proc/loadavg")
      (call-with-input-file "/proc/loadavg" get-line)
      "unknown"))

(ensure-directory directory)
(printf "Load average at the start: ~a\n\n" (load-average))

(printf "Each cell is the median of ~a processes, with the range; ns per call, and MB/s for 100 MiB.\n\n" repeats)
(printf "| row | algorithm | bytes | o2 ns | o3 ns | o2 MB/s | o3 MB/s |\n|---|---|--:|--:|--:|--:|--:|\n")
(for-each
  (lambda (spec)
    (let ([row (car spec)] [algorithm (cadr spec)])
      (for-each
        (lambda (size)
          (let ([o2 (measure 2 row algorithm size)] [o3 (measure 3 row algorithm size)])
            (printf "| ~a | ~a | ~a | ~a | ~a | ~a | ~a |\n" row algorithm size
              (summary (map car o2)) (summary (map car o3))
              (summary (map cadr o2)) (summary (map cadr o3)))))
        '(64 4096 104857600))))
  '((bare sha256) (one-shot sha256) (incremental sha256) (port sha256) (file sha256) (hmac sha256)
    (one-shot sha512) (incremental sha512) (file sha512)))

(printf "\nOne-shot, 1 MiB, optimize-level 2, MB/s:\n\n| algorithm | MB/s |\n|---|--:|\n")
(for-each
  (lambda (algorithm)
    (printf "| ~a | ~a |\n" algorithm (summary (map cadr (measure 2 'one-shot algorithm 1048576)))))
  '(md5 sha1 sha224 sha256 sha384 sha512 sha512/224 sha512/256 sha3-224 sha3-256 sha3-384 sha3-512
    shake128 shake256 blake2b-512 blake2s-256))

(printf "\nA plain call against a collect-safe call with both bytevectors locked, SHA-256, ns per call:\n\n")
(printf "| bytes | plain | collect-safe, locked | difference |\n|--:|--:|--:|--:|\n")
(let ([runs (repeat (lambda () (run 2 "threshold" "SHA2-256" 1)))])
  (for-each
    (lambda (i)
      (let ([plain (map (lambda (r) (cadr (list-ref r i))) runs)]
            [locked (map (lambda (r) (caddr (list-ref r i))) runs)])
        (printf "| ~a | ~a | ~a | ~a |\n" (car (list-ref (car runs) i)) (summary plain) (summary locked)
          (round-figure (- (median locked) (median plain))))))
    (iota (length (car runs)))))

(printf "\nThe longest step of a thread allocating 256 KiB per step for 3 s while another thread runs the case over 100 MiB, ms, three runs:\n\n")
(printf "| case | longest step, ms | steps | runs of the case |\n|---|--:|--:|--:|\n")
(for-each
  (lambda (case-name)
    (let ([runs (map (lambda (i) (car (run 2 "stall" case-name 3))) (iota 3))])
      (printf "| ~a | ~{~a~^, ~} | ~{~a~^, ~} | ~{~a~^, ~} |\n" case-name
        (map (lambda (r) (round-figure (car r))) runs) (map cadr runs) (map caddr runs))))
  '(none plain digest incremental hmac port compare pbkdf2))

(printf "\nLoad average at the end: ~a\n" (load-average))
