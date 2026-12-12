(library (vectors)
  (export hex->bytevector bytevector->hex bytevector-prefix
    read-rsp rsp-ref read-json json-ref
    all-algorithms fixed-size-algorithms algorithm-named)
  (import (chezscheme) (digest))

  (define (hex->bytevector s)
    (let* ([n (fxquotient (string-length s) 2)] [bv (make-bytevector n)])
      (do ([i 0 (fx+ i 1)]) ((fx= i n) bv)
        (bytevector-u8-set! bv i (string->number (substring s (fx* 2 i) (fx+ (fx* 2 i) 2)) 16)))))

  (define (bytevector->hex bv)
    (let* ([digits "0123456789abcdef"] [n (bytevector-length bv)] [s (make-string (fx* 2 n))])
      (do ([i 0 (fx+ i 1)]) ((fx= i n) s)
        (let ([b (bytevector-u8-ref bv i)])
          (string-set! s (fx* 2 i) (string-ref digits (fxsrl b 4)))
          (string-set! s (fx+ (fx* 2 i) 1) (string-ref digits (fxand b 15)))))))

  (define (bytevector-prefix bv n)
    (let ([prefix (make-bytevector n)])
      (bytevector-copy! bv 0 prefix 0 n)
      prefix))

  (define (open-data path)
    (open-file-input-port path (file-options compressed) (buffer-mode block) (native-transcoder)))

  (define (trim s)
    (let* ([n (string-length s)]
           [start (let loop ([i 0])
                    (if (and (fx< i n) (char-whitespace? (string-ref s i))) (loop (fx+ i 1)) i))]
           [end (let loop ([i n])
                  (if (and (fx> i start) (char-whitespace? (string-ref s (fx- i 1)))) (loop (fx- i 1)) i))])
      (substring s start end)))

  (define (split-at-equals s)
    (let loop ([i 0])
      (cond
        [(fx= i (string-length s)) #f]
        [(char=? (string-ref s i) #\=)
         (cons (trim (substring s 0 i)) (trim (substring s (fx+ i 1) (string-length s))))]
        [else (loop (fx+ i 1))])))

  ;; A CAVP response file is blank-line separated groups of "name = value"
  ;; lines, under "[name = value]" lines that hold for the groups after them.
  ;; Each group is returned as one association list, its own fields first.
  (define (read-rsp path)
    (call-with-port (open-data path)
      (lambda (p)
        (let loop ([headers '()] [fields '()] [groups '()])
          (let ([line (get-line p)])
            (define (end-group) (if (null? fields) groups (cons (append (reverse fields) headers) groups)))
            (if (eof-object? line)
                (reverse (end-group))
                (let ([line (trim line)])
                  (cond
                    [(string=? line "") (loop headers '() (end-group))]
                    [(char=? (string-ref line 0) #\#) (loop headers fields groups)]
                    [(char=? (string-ref line 0) #\[)
                     (let ([field (split-at-equals (substring line 1 (fx- (string-length line) 1)))])
                       (loop (if field (cons field headers) headers) fields groups))]
                    [else
                     (let ([field (split-at-equals line)])
                       (loop headers (if field (cons field fields) fields) groups))]))))))))

  (define (rsp-ref group name)
    (let ([field (assoc name group)])
      (unless field (errorf 'rsp-ref "no field ~s in ~s" name group))
      (cdr field)))

  ;; Objects read as association lists with string keys, arrays as lists.
  (define (read-json path)
    (call-with-port (open-data path)
      (lambda (p)
        (define (fail) (errorf 'read-json "bad JSON in ~a at ~s" path (port-position p)))
        (define (skip-space)
          (let ([c (peek-char p)])
            (when (and (char? c) (char-whitespace? c)) (read-char p) (skip-space))))
        (define (expect c)
          (unless (eqv? (read-char p) c) (fail)))
        (define (read-word word value)
          (string-for-each expect word)
          value)
        (define (read-hex4)
          (let ([n (string->number (list->string (list (read-char p) (read-char p) (read-char p) (read-char p))) 16)])
            (or n (fail))))
        (define (read-string-body)
          (let loop ([chars '()])
            (let ([c (read-char p)])
              (cond
                [(eof-object? c) (fail)]
                [(char=? c #\") (list->string (reverse chars))]
                [(char=? c #\\)
                 (let ([e (read-char p)])
                   (case e
                     [(#\" #\\ #\/) (loop (cons e chars))]
                     [(#\b) (loop (cons #\backspace chars))]
                     [(#\f) (loop (cons #\page chars))]
                     [(#\n) (loop (cons #\newline chars))]
                     [(#\r) (loop (cons #\return chars))]
                     [(#\t) (loop (cons #\tab chars))]
                     [(#\u)
                      (let ([u (read-hex4)])
                        (if (fx<= #xd800 u #xdbff)
                            (begin
                              (expect #\\)
                              (expect #\u)
                              (let ([low (read-hex4)])
                                (loop (cons (integer->char (+ #x10000 (fx* (fx- u #xd800) #x400) (fx- low #xdc00)))
                                            chars))))
                            (loop (cons (integer->char u) chars))))]
                     [else (fail)]))]
                [else (loop (cons c chars))]))))
        (define (read-number)
          (let loop ([chars '()])
            (let ([c (peek-char p)])
              (if (and (char? c) (or (char-numeric? c) (memv c '(#\- #\+ #\. #\e #\E))))
                  (begin (read-char p) (loop (cons c chars)))
                  (or (string->number (list->string (reverse chars))) (fail))))))
        (define (read-sequence close read-item)
          (skip-space)
          (if (eqv? (peek-char p) close)
              (begin (read-char p) '())
              (let loop ([items (list (read-item))])
                (skip-space)
                (let ([c (read-char p)])
                  (cond
                    [(eqv? c #\,) (loop (cons (read-item) items))]
                    [(eqv? c close) (reverse items)]
                    [else (fail)])))))
        (define (read-member)
          (skip-space)
          (expect #\")
          (let ([key (read-string-body)])
            (skip-space)
            (expect #\:)
            (cons key (read-value))))
        (define (read-value)
          (skip-space)
          (let ([c (read-char p)])
            (cond
              [(eqv? c #\{) (read-sequence #\} read-member)]
              [(eqv? c #\[) (read-sequence #\] read-value)]
              [(eqv? c #\") (read-string-body)]
              [(eqv? c #\t) (read-word "rue" #t)]
              [(eqv? c #\f) (read-word "alse" #f)]
              [(eqv? c #\n) (read-word "ull" 'null)]
              [(and (char? c) (or (char-numeric? c) (char=? c #\-)))
               (unread-char c p)
               (read-number)]
              [else (fail)])))
        (let ([value (read-value)])
          (skip-space)
          (unless (eof-object? (peek-char p)) (fail))
          value))))

  (define (json-ref object key)
    (let ([member (assoc key object)])
      (unless member (errorf 'json-ref "no member ~s" key))
      (cdr member)))

  (define fixed-size-algorithms
    (list md5 sha1 sha224 sha256 sha384 sha512 sha512/224 sha512/256
          sha3-224 sha3-256 sha3-384 sha3-512 blake2b-512 blake2s-256))

  (define all-algorithms
    (append fixed-size-algorithms (list (shake128 32) (shake256 64))))

  (define (algorithm-named name)
    (or (find (lambda (a) (eq? (digest-algorithm-name a) name)) all-algorithms)
        (errorf 'algorithm-named "no algorithm ~s" name))))
