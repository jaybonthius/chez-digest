(import (chezscheme) (digest) (vectors))

(define directory "build/differential")
(define cases-path (string-append directory "/cases.txt"))
(define results-path (string-append directory "/results.txt"))

(random-seed 20261212)

(define (random-bytes n)
  (let ([bv (make-bytevector n)])
    (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
      (bytevector-u8-set! bv i (random 256)))))

(define (pick items) (list-ref items (random (length items))))

;; Lengths around one and two blocks, SHA-2's padding boundary, a few
;; random ones, and inputs large enough for calls that let other threads
;; collect.
(define (message-sizes a)
  (let ([b (digest-algorithm-block-size a)])
    (append (list 0 1 2 (fx- b 9) (fx- b 8) (fx- b 1) b (fx+ b 1) (fx- (fx* 2 b) 1) (fx* 2 b)
                  (fx+ (fx* 2 b) 1) 1000 16383 16384 16385 1048579)
            (map (lambda (i) (random 5000)) (iota 60))
            (map (lambda (i) (+ 5000 (random 70000))) (iota 3)))))

(define (key-sizes a)
  (let ([b (digest-algorithm-block-size a)])
    (list 0 1 (fx- b 1) b (fx+ b 1) (fx+ (fx* 2 b) 3) (random 300))))

;; A case is the operation, the algorithm, the arguments as the file
;; writes them, and a thunk for each way the library computes it.
(define-record-type case-entry (fields operation algorithm arguments computations))

(define (hex-field bv) (string-append "x" (bytevector->hex bv)))

(define (in-pieces make bv)
  (let ([c (make)] [n (bytevector-length bv)])
    (let loop ([i 0])
      (when (fx< i n)
        (let ([j (fxmin n (fx+ i (if (fx= 0 (random 8)) (+ 1 (random 40000)) (+ 1 (random 300)))))])
          (digest-update! c bv i j)
          (loop j))))
    (digest-final! c)))

(define (digest-cases)
  (apply append
    (map
      (lambda (a)
        (map
          (lambda (n)
            (let* ([a (case (digest-algorithm-name a)
                        [(shake128) (shake128 (pick '(1 16 32 167 168 169 500)))]
                        [(shake256) (shake256 (pick '(1 32 64 135 136 137 500)))]
                        [else a])]
                   [bv (random-bytes n)])
              (make-case-entry "digest" a (list (number->string (digest-algorithm-size a)) (hex-field bv))
                (list (lambda () (digest a bv))
                      (lambda () (in-pieces (lambda () (make-digest-context a)) bv))))))
          (message-sizes a)))
      all-algorithms)))

(define (hmac-cases)
  (apply append
    (map
      (lambda (a)
        (map
          (lambda (key-size message-size)
            (let ([key (random-bytes key-size)] [bv (random-bytes message-size)])
              (make-case-entry "hmac" a (list (hex-field key) (hex-field bv))
                (list (lambda () (hmac a key bv))
                      (lambda () (in-pieces (lambda () (make-hmac-context a key)) bv))))))
          (apply append (map (lambda (n) (list n n n n)) (key-sizes a)))
          (apply append (map (lambda (n) (list 0 (random 300) (random 5000) (+ 16384 (random 60000))))
                             (key-sizes a)))))
      fixed-size-algorithms)))

(define (kdf-cases)
  (apply append
    (map
      (lambda (a)
        (let ([n (digest-algorithm-size a)] [b (digest-algorithm-block-size a)])
          (append
            (map
              (lambda (size)
                (let ([key (random-bytes (random 100))] [salt (random-bytes (pick (list 0 1 n b (fx+ b 5))))]
                      [info (random-bytes (random 300))])
                  (make-case-entry "hkdf" a
                    (list (hex-field key) (hex-field salt) (hex-field info) (number->string size))
                    (list (lambda () (hkdf a key salt info size))))))
              (append (list 1 (fx- n 1) n (fx+ n 1) (fx* 255 n))
                      (map (lambda (i) (fx+ 1 (random (fx* 255 n)))) (iota 10))))
            (map
              (lambda (salt-size)
                (let ([key (random-bytes (random 100))] [salt (random-bytes salt-size)])
                  (make-case-entry "hkdf-extract" a (list (hex-field key) (hex-field salt))
                    (list (lambda () (hkdf-extract a key salt))))))
              (list 0 n (fx+ b 1)))
            (map
              (lambda (prk-size)
                (let ([prk (random-bytes prk-size)] [info (random-bytes (random 100))]
                      [size (fx+ 1 (random (fx* 255 n)))])
                  (make-case-entry "hkdf-expand" a (list (hex-field prk) (hex-field info) (number->string size))
                    (list (lambda () (hkdf-expand a prk info size))))))
              (list 3 n (fx+ n 7)))
            (map
              (lambda (iterations)
                (let ([password (random-bytes (random 100))] [salt (random-bytes (random 40))]
                      [size (pick (list 1 (fx- n 1) n (fx+ n 1) (fx+ (fx* 3 n) 5)))])
                  (make-case-entry "pbkdf2" a
                    (list (hex-field password) (hex-field salt) (number->string iterations) (number->string size))
                    (list (lambda () (pbkdf2 a password salt iterations size))))))
              (append (list 1 2 3 1000) (map (lambda (i) (fx+ 1 (random 3000))) (iota 6)))))))
      fixed-size-algorithms)))

(define cases (list->vector (append (digest-cases) (hmac-cases) (kdf-cases))))

(define (ensure-directory d)
  (unless (file-directory? d)
    (ensure-directory (path-parent d))
    (mkdir d)))

(ensure-directory directory)

(call-with-output-file cases-path
  (lambda (p)
    (vector-for-each
      (lambda (entry i)
        (fprintf p "~a ~a ~a~{ ~a~}\n" i (case-entry-operation entry)
          (digest-algorithm-name (case-entry-algorithm entry)) (case-entry-arguments entry)))
      cases
      (list->vector (iota (vector-length cases)))))
  'truncate)

(unless (= 0 (system (format "~a tests/differential.py ~a ~a" (or (getenv "PYTHON") "python3") cases-path results-path)))
  (errorf 'differential "the Python reference failed"))

(define (reference field)
  (and (not (string=? field "none")) (hex->bytevector (substring field 1 (string-length field)))))

(define (read-results)
  (call-with-input-file results-path
    (lambda (p)
      (let loop ([results '()])
        (let ([line (get-line p)])
          (if (eof-object? line)
              (list->vector (reverse results))
              (let* ([fields (split line)])
                (loop (cons (cons (reference (cadr fields)) (reference (caddr fields))) results)))))))))

(define (split line)
  (let loop ([chars (string->list line)] [field '()] [fields '()])
    (cond
      [(null? chars) (reverse (cons (list->string (reverse field)) fields))]
      [(char=? (car chars) #\space) (loop (cdr chars) '() (cons (list->string (reverse field)) fields))]
      [else (loop (cdr chars) (cons (car chars) field) fields)])))

(define results (read-results))
(define counts (make-hashtable equal-hash equal?))
(define failures 0)

(define (count! key what)
  (let ([v (or (hashtable-ref counts key #f)
               (let ([v (make-vector 5 0)]) (hashtable-set! counts key v) v))])
    (vector-set! v what (fx+ 1 (vector-ref v what)))))

(vector-for-each
  (lambda (entry result i)
    (let ([key (cons (case-entry-operation entry) (digest-algorithm-name (case-entry-algorithm entry)))]
          [python (car result)]
          [openssl (cdr result)])
      (count! key 0)
      (for-each
        (lambda (compute)
          (let ([ours (compute)])
            (count! key 1)
            (unless (equal? ours python)
              (set! failures (+ failures 1))
              (printf "case ~a: Python gives ~a, the library ~a\n" i (bytevector->hex python) (bytevector->hex ours)))
            (cond
              [(not openssl) (count! key 4)]
              [(equal? ours openssl) (count! key 3)]
              [else
               (set! failures (+ failures 1))
               (printf "case ~a: openssl gives ~a, the library ~a\n" i (bytevector->hex openssl) (bytevector->hex ours))])
            (when (equal? ours python) (count! key 2))))
        (case-entry-computations entry))))
  cases
  results
  (list->vector (iota (vector-length cases))))

(printf "| operation | algorithm | cases | results | equal to Python's | equal to openssl's | openssl refused |\n")
(printf "|---|---|--:|--:|--:|--:|--:|\n")
(for-each
  (lambda (key)
    (let ([v (hashtable-ref counts key #f)])
      (printf "| ~a | ~a | ~a | ~a | ~a | ~a | ~a |\n" (car key) (cdr key)
        (vector-ref v 0) (vector-ref v 1) (vector-ref v 2) (vector-ref v 3) (vector-ref v 4))))
  (sort (lambda (a b) (string<? (format "~a ~a" (car a) (cdr a)) (format "~a ~a" (car b) (cdr b))))
        (vector->list (hashtable-keys counts))))
(printf "~a cases, ~a disagreements\n" (vector-length cases) failures)
(exit (if (= failures 0) 0 1))
