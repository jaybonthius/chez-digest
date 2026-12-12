(library (digest)
  (export
    md5 sha1 sha224 sha256 sha384 sha512 sha512/224 sha512/256
    sha3-224 sha3-256 sha3-384 sha3-512 shake128 shake256 blake2b-512 blake2s-256
    digest-algorithm? digest-algorithm-name digest-algorithm-size digest-algorithm-block-size
    digest-algorithm-available?

    digest digest-port digest-file

    make-digest-context make-hmac-context digest-context? digest-update! digest-copy digest-final!

    hmac hkdf hkdf-extract hkdf-expand pbkdf2

    digest=?)
  (import (chezscheme) (digest libcrypto))

  ;; A plain foreign call holds up every other thread's collection until it
  ;; returns. From this size on, a call lets other threads collect, with its
  ;; bytevectors locked in place, which costs a fixed amount more per call.
  (define collect-safe-size 16384)

  (define port-buffer-size 65536)

  (define-record-type digest-algorithm (nongenerative) (sealed #t)
    (fields name c-name size block-size md extendable? hmac-template))

  (define (digest-algorithm-available? a)
    (unless (digest-algorithm? a)
      (assertion-violationf 'digest-algorithm-available? "~s is not a digest algorithm" a))
    (not (= (digest-algorithm-md a) 0)))

  (define (c-string s)
    (let* ([bytes (string->utf8 s)]
           [n (bytevector-length bytes)]
           [c (make-immobile-bytevector (fx+ n 1) 0)])
      (bytevector-copy! bytes 0 c 0 n)
      c))

  ;; OSSL_PARAM on LP64: key, data type and padding, data, data size, return size.
  (define param-size 40)
  (define param-integer 1)
  (define param-unsigned-integer 2)
  (define param-utf8-string 4)
  (define param-octet-string 5)
  (define param-unmodified (- (expt 2 64) 1))

  (define digest-key (c-string "digest"))
  (define key-key (c-string "key"))
  (define salt-key (c-string "salt"))
  (define info-key (c-string "info"))
  (define mode-key (c-string "mode"))
  (define pass-key (c-string "pass"))
  (define iter-key (c-string "iter"))
  (define pkcs5-key (c-string "pkcs5"))

  (define-record-type param (nongenerative) (sealed #t)
    (fields key type data))

  (define (c-integer size value)
    (let ([data (make-immobile-bytevector size)])
      (bytevector-uint-set! data 0 value (native-endianness) size)
      data))

  ;; Every key and data bytevector must stay where it is until the call that
  ;; reads the array returns: the keys and integers are immobile, and the
  ;; caller locks the rest.
  (define (fill-params! array params)
    (let loop ([params params] [at 0])
      (unless (null? params)
        (let* ([p (car params)] [key (param-key p)] [type (param-type p)] [data (param-data p)])
          (bytevector-u64-native-set! array at (object->reference-address key))
          (bytevector-u32-native-set! array (fx+ at 8) type)
          (bytevector-u64-native-set! array (fx+ at 16) (object->reference-address data))
          (bytevector-u64-native-set! array (fx+ at 24)
            (if (fx= type param-utf8-string)
                (fx- (bytevector-length data) 1)
                (bytevector-length data)))
          (bytevector-u64-native-set! array (fx+ at 32) param-unmodified)
          (loop (cdr params) (fx+ at param-size))))))

  (define (make-param-array params)
    (let ([array (make-immobile-bytevector (fx* (fx+ (length params) 1) param-size) 0)])
      (fill-params! array params)
      array))

  (define (raise-libcrypto-error who)
    (let ([reason (libcrypto-error-reason)])
      (if reason
          (errorf who "libcrypto failed: ~a" reason)
          (errorf who "libcrypto failed"))))

  (define hmac-mac
    (let ([mac (evp-mac-fetch 0 "HMAC" 0)])
      (when (= mac 0) (libcrypto-error-reason))
      mac))

  (define (make-hmac-template md c-name)
    (if (or (= hmac-mac 0) (= md 0))
        0
        (let ([ctx (evp-mac-ctx-new hmac-mac)])
          (cond
            [(= ctx 0) (libcrypto-error-reason) 0]
            [(fx= 1 (evp-mac-ctx-set-params ctx
                      (make-param-array (list (make-param digest-key param-utf8-string c-name)))))
             ctx]
            [else (libcrypto-error-reason) (evp-mac-ctx-free ctx) 0]))))

  ;; Fetched once for the life of the process: an implicit fetch on each
  ;; call costs as much again as hashing 64 bytes.
  (define (fetch-algorithm name openssl-name size block-size extendable?)
    (let* ([c-name (c-string openssl-name)]
           [md (evp-md-fetch 0 openssl-name 0)])
      (when (= md 0) (libcrypto-error-reason))
      (make-digest-algorithm name c-name size block-size md extendable?
        (if extendable? 0 (make-hmac-template md c-name)))))

  (define md5 (fetch-algorithm 'md5 "MD5" 16 64 #f))
  (define sha1 (fetch-algorithm 'sha1 "SHA1" 20 64 #f))
  (define sha224 (fetch-algorithm 'sha224 "SHA2-224" 28 64 #f))
  (define sha256 (fetch-algorithm 'sha256 "SHA2-256" 32 64 #f))
  (define sha384 (fetch-algorithm 'sha384 "SHA2-384" 48 128 #f))
  (define sha512 (fetch-algorithm 'sha512 "SHA2-512" 64 128 #f))
  (define sha512/224 (fetch-algorithm 'sha512/224 "SHA2-512/224" 28 128 #f))
  (define sha512/256 (fetch-algorithm 'sha512/256 "SHA2-512/256" 32 128 #f))
  (define sha3-224 (fetch-algorithm 'sha3-224 "SHA3-224" 28 144 #f))
  (define sha3-256 (fetch-algorithm 'sha3-256 "SHA3-256" 32 136 #f))
  (define sha3-384 (fetch-algorithm 'sha3-384 "SHA3-384" 48 104 #f))
  (define sha3-512 (fetch-algorithm 'sha3-512 "SHA3-512" 64 72 #f))
  (define blake2b-512 (fetch-algorithm 'blake2b-512 "BLAKE2B-512" 64 128 #f))
  (define blake2s-256 (fetch-algorithm 'blake2s-256 "BLAKE2S-256" 32 64 #f))
  (define shake128-any-size (fetch-algorithm 'shake128 "SHAKE-128" 0 168 #t))
  (define shake256-any-size (fetch-algorithm 'shake256 "SHAKE-256" 0 136 #t))

  (define (sized-shake who a size)
    (unless (and (fixnum? size) (fx>= size 0))
      (assertion-violationf who "~s is not a nonnegative fixnum" size))
    (make-digest-algorithm (digest-algorithm-name a) (digest-algorithm-c-name a) size
      (digest-algorithm-block-size a) (digest-algorithm-md a) #t 0))

  (define (shake128 size) (sized-shake 'shake128 shake128-any-size size))
  (define (shake256 size) (sized-shake 'shake256 shake256-any-size size))

  (define hkdf-kdf
    (let ([kdf (evp-kdf-fetch 0 "HKDF" 0)])
      (when (= kdf 0) (libcrypto-error-reason))
      kdf))

  (define pbkdf2-kdf
    (let ([kdf (evp-kdf-fetch 0 "PBKDF2" 0)])
      (when (= kdf 0) (libcrypto-error-reason))
      kdf))

  (define (check-algorithm who a)
    (unless (digest-algorithm? a)
      (assertion-violationf who "~s is not a digest algorithm" a))
    (when (= (digest-algorithm-md a) 0)
      (errorf who "~s is not available in the loaded libcrypto" a)))

  (define (check-fixed-size who a)
    (check-algorithm who a)
    (when (digest-algorithm-extendable? a)
      (assertion-violationf who "~s has no fixed output size" a)))

  (define (check-hmac who a)
    (check-fixed-size who a)
    (when (= (digest-algorithm-hmac-template a) 0)
      (errorf who "HMAC over ~s is not available in the loaded libcrypto" a)))

  (define (check-kdf who kdf name)
    (when (= kdf 0)
      (errorf who "~a is not available in the loaded libcrypto" name)))

  ;; Keys, passwords and derived keys are secrets, so they are left out of
  ;; error messages.
  (define (check-bytevector who what x)
    (unless (bytevector? x)
      (assertion-violationf who "the ~a is not a bytevector" what)))

  (define (check-range who bv start end)
    (unless (and (fixnum? start) (fixnum? end) (fx<= 0 start end (bytevector-length bv)))
      (assertion-violationf who "~s to ~s is not a range of a bytevector of length ~s"
        start end (bytevector-length bv))))

  (define (check-size who size limit)
    (unless (and (fixnum? size) (fx<= 0 size limit))
      (assertion-violationf who "~s is not a size from 0 to ~s" size limit)))

  ;; Interrupts stay off from the lock to the unlock: a handler that escaped
  ;; between them would leave the bytevectors locked for good.
  (define (call-locked bytevectors call)
    (with-interrupts-disabled
      (for-each lock-object bytevectors)
      (let ([result (call)])
        (for-each unlock-object bytevectors)
        result)))

  (define (bytevector-address bv start)
    (+ (object->reference-address bv) start))

  (define-record-type (digest-context make-context-record digest-context?) (nongenerative) (sealed #t)
    (fields algorithm hmac? (mutable address)))

  (define (free-context-address! hmac? address)
    (if hmac? (evp-mac-ctx-free address) (evp-md-ctx-free address)))

  ;; libcrypto's memory for a context is freed once the context is
  ;; unreachable, unless digest-final! freed it first.
  (define dropped-contexts (make-guardian))
  (define dropped-contexts-mutex (make-mutex))

  ;; A guardian hands each object out once only when one thread at a time
  ;; asks; a thread that finds another draining leaves the work to it, since
  ;; waiting with interrupts off would hold up collections. Interrupts are
  ;; off so that a handler that escaped could not leave the mutex held or
  ;; drop a context taken from the guardian before freeing it.
  (define (free-dropped-contexts!)
    (with-interrupts-disabled
      (when (mutex-acquire dropped-contexts-mutex #f)
        (let loop ()
          (let ([c (dropped-contexts)])
            (when c
              (let ([address (digest-context-address c)])
                (unless (= address 0)
                  (free-context-address! (digest-context-hmac? c) address)))
              (loop))))
        (mutex-release dropped-contexts-mutex))))

  ;; Called with interrupts off, so that libcrypto's context is owned by a
  ;; guarded record before a handler could escape and leak it.
  (define (guarded-context a hmac? address)
    (let ([c (make-context-record a hmac? address)])
      (dropped-contexts c)
      c))

  (define (new-digest-context who a)
    (free-dropped-contexts!)
    (or (with-interrupts-disabled
          (let ([address (evp-md-ctx-new)])
            (cond
              [(= address 0) #f]
              [(fx= 1 (evp-digest-init-ex2 address (digest-algorithm-md a) 0))
               (guarded-context a #f address)]
              [else (evp-md-ctx-free address) #f])))
        (raise-libcrypto-error who)))

  (define (new-hmac-context who a key)
    (free-dropped-contexts!)
    (or (with-interrupts-disabled
          (let ([address (evp-mac-ctx-dup (digest-algorithm-hmac-template a))])
            (cond
              [(= address 0) #f]
              [(fx= 1 (let ([n (bytevector-length key)])
                        (if (fx< n collect-safe-size)
                            (evp-mac-init address key n 0)
                            (call-locked (list key)
                              (lambda ()
                                (evp-mac-init/collect-safe address (bytevector-address key 0) n 0))))))
               (guarded-context a #t address)]
              [else (evp-mac-ctx-free address) #f])))
        (raise-libcrypto-error who)))

  (define (update! who c bv start end)
    (let ([n (fx- end start)] [hmac? (digest-context-hmac? c)] [context (digest-context-address c)])
      (unless (fx= 1
                (if (fx< n collect-safe-size)
                    (if hmac?
                        (evp-mac-update context (make-ftype-scheme-object-pointer bv start) n)
                        (evp-digest-update context (make-ftype-scheme-object-pointer bv start) n))
                    (call-locked (list bv)
                      (lambda ()
                        (if hmac?
                            (evp-mac-update/collect-safe context (bytevector-address bv start) n)
                            (evp-digest-update/collect-safe context (bytevector-address bv start) n))))))
        (raise-libcrypto-error who))
      (keep-live c)))

  (define (final! who c)
    (let* ([a (digest-context-algorithm c)]
           [size (digest-algorithm-size a)]
           [out (make-bytevector size)]
           [ok (with-interrupts-disabled
                 (let ([context (digest-context-address c)])
                   (digest-context-address-set! c 0)
                   (let ([ok (cond
                               [(digest-context-hmac? c) (evp-mac-final context out 0 size)]
                               [(digest-algorithm-extendable? a) (evp-digest-final-xof context out size)]
                               [else (evp-digest-final-ex context out 0)])])
                     (free-context-address! (digest-context-hmac? c) context)
                     ok)))])
      (unless (fx= ok 1) (raise-libcrypto-error who))
      out))

  (define (check-context who c)
    (unless (digest-context? c)
      (assertion-violationf who "~s is not a digest context" c))
    (when (= (digest-context-address c) 0)
      (assertion-violationf who "~s is finished" c)))

  (define (make-digest-context a)
    (define who 'make-digest-context)
    (check-algorithm who a)
    (new-digest-context who a))

  (define (make-hmac-context a key)
    (define who 'make-hmac-context)
    (check-hmac who a)
    (check-bytevector who "key" key)
    (new-hmac-context who a key))

  (define digest-update!
    (case-lambda
      [(c bv)
       (check-bytevector 'digest-update! "data" bv)
       (digest-update! c bv 0 (bytevector-length bv))]
      [(c bv start end)
       (define who 'digest-update!)
       (check-context who c)
       (check-bytevector who "data" bv)
       (check-range who bv start end)
       (update! who c bv start end)]))

  (define (digest-copy c)
    (define who 'digest-copy)
    (check-context who c)
    (free-dropped-contexts!)
    (let* ([a (digest-context-algorithm c)]
           [context (digest-context-address c)]
           [copy (with-interrupts-disabled
                   (if (digest-context-hmac? c)
                       (let ([address (evp-mac-ctx-dup context)])
                         (and (not (= address 0)) (guarded-context a #t address)))
                       (let ([address (evp-md-ctx-new)])
                         (cond
                           [(= address 0) #f]
                           [(fx= 1 (evp-md-ctx-copy-ex address context))
                            (guarded-context a #f address)]
                           [else (evp-md-ctx-free address) #f]))))])
      (keep-live c)
      (or copy (raise-libcrypto-error who))))

  (define (digest-final! c)
    (define who 'digest-final!)
    (check-context who c)
    (final! who c))

  (define (digest-range who a bv start end)
    (if (digest-algorithm-extendable? a)
        (let ([c (new-digest-context who a)])
          (update! who c bv start end)
          (final! who c))
        (let ([out (make-bytevector (digest-algorithm-size a))] [n (fx- end start)])
          (unless (fx= 1
                    (if (fx< n collect-safe-size)
                        (evp-digest (make-ftype-scheme-object-pointer bv start) n out 0
                          (digest-algorithm-md a) 0)
                        (call-locked (list bv out)
                          (lambda ()
                            (evp-digest/collect-safe (bytevector-address bv start) n
                              (bytevector-address out 0) 0 (digest-algorithm-md a) 0)))))
            (raise-libcrypto-error who))
          out)))

  (define digest
    (case-lambda
      [(a bv)
       (check-bytevector 'digest "data" bv)
       (digest a bv 0 (bytevector-length bv))]
      [(a bv start end)
       (define who 'digest)
       (check-algorithm who a)
       (check-bytevector who "data" bv)
       (check-range who bv start end)
       (digest-range who a bv start end)]))

  ;; A file port reads a large count straight into the bytevector, and the
  ;; kernel copies into memory that is not 16-byte aligned at a third of the
  ;; speed (measured on x86-64 Linux); a bytevector's data starts 8 bytes
  ;; past such a boundary, so the reads start where it lies.
  (define (digest-port-to-end who a port)
    (let* ([c (new-digest-context who a)]
           [buffer (make-bytevector (fx+ port-buffer-size 15))]
           [start (fxand (fx- 16 (fxand (object->reference-address buffer) 15)) 15)])
      (let loop ()
        (let ([n (get-bytevector-n! port buffer start port-buffer-size)])
          (unless (eof-object? n)
            (update! who c buffer start (fx+ start n))
            (loop))))
      (final! who c)))

  (define (digest-port a port)
    (define who 'digest-port)
    (check-algorithm who a)
    (unless (and (input-port? port) (binary-port? port))
      (assertion-violationf who "~s is not a binary input port" port))
    (digest-port-to-end who a port))

  (define (digest-file a path)
    (define who 'digest-file)
    (check-algorithm who a)
    (unless (string? path)
      (assertion-violationf who "~s is not a string" path))
    (let ([port (open-file-input-port path)])
      (dynamic-wind
        void
        (lambda () (digest-port-to-end who a port))
        (lambda () (close-port port)))))

  (define hmac
    (case-lambda
      [(a key bv)
       (check-bytevector 'hmac "data" bv)
       (hmac a key bv 0 (bytevector-length bv))]
      [(a key bv start end)
       (define who 'hmac)
       (check-hmac who a)
       (check-bytevector who "key" key)
       (check-bytevector who "data" bv)
       (check-range who bv start end)
       (let ([c (new-hmac-context who a key)])
         (update! who c bv start end)
         (final! who c))]))

  (define (derive who kdf size params)
    (let* ([out (make-bytevector size)]
           [ok (call-locked (cons out (map param-data params))
                 (lambda ()
                   (let ([array (make-param-array params)] [context (evp-kdf-ctx-new kdf)])
                     (if (= context 0)
                         0
                         (let ([ok (evp-kdf-derive/collect-safe context (bytevector-address out 0) size
                                     (bytevector-address array 0))])
                           (keep-live array)
                           (evp-kdf-ctx-free context)
                           ok)))))])
      (unless (fx= ok 1) (raise-libcrypto-error who))
      out))

  (define hkdf-extract-and-expand 0)
  (define hkdf-extract-only 1)
  (define hkdf-expand-only 2)

  (define (hkdf-params a mode)
    (list (make-param digest-key param-utf8-string (digest-algorithm-c-name a))
          (make-param mode-key param-integer (c-integer 4 mode))))

  (define (hkdf a key salt info size)
    (define who 'hkdf)
    (check-fixed-size who a)
    (check-kdf who hkdf-kdf "HKDF")
    (check-bytevector who "key" key)
    (check-bytevector who "salt" salt)
    (check-bytevector who "info" info)
    (check-size who size (fx* 255 (digest-algorithm-size a)))
    ;; RFC 5869 defines a size of 0, as the empty string; libcrypto refuses it.
    (if (fx= size 0)
        (make-bytevector 0)
        (derive who hkdf-kdf size
          (cons* (make-param key-key param-octet-string key)
                 (make-param salt-key param-octet-string salt)
                 (make-param info-key param-octet-string info)
                 (hkdf-params a hkdf-extract-and-expand)))))

  (define (hkdf-extract a key salt)
    (define who 'hkdf-extract)
    (check-fixed-size who a)
    (check-kdf who hkdf-kdf "HKDF")
    (check-bytevector who "key" key)
    (check-bytevector who "salt" salt)
    (derive who hkdf-kdf (digest-algorithm-size a)
      (cons* (make-param key-key param-octet-string key)
             (make-param salt-key param-octet-string salt)
             (hkdf-params a hkdf-extract-only))))

  (define (hkdf-expand a prk info size)
    (define who 'hkdf-expand)
    (check-fixed-size who a)
    (check-kdf who hkdf-kdf "HKDF")
    (check-bytevector who "pseudorandom key" prk)
    (check-bytevector who "info" info)
    (check-size who size (fx* 255 (digest-algorithm-size a)))
    (if (fx= size 0)
        (make-bytevector 0)
        (derive who hkdf-kdf size
          (cons* (make-param key-key param-octet-string prk)
                 (make-param info-key param-octet-string info)
                 (hkdf-params a hkdf-expand-only)))))

  (define (pbkdf2 a password salt iterations size)
    (define who 'pbkdf2)
    (check-fixed-size who a)
    (check-kdf who pbkdf2-kdf "PBKDF2")
    (check-bytevector who "password" password)
    (check-bytevector who "salt" salt)
    (unless (and (fixnum? iterations) (fx> iterations 0))
      (assertion-violationf who "~s is not a positive fixnum" iterations))
    (let ([limit (* (- (expt 2 32) 1) (digest-algorithm-size a))])
      (unless (and (fixnum? size) (fx> size 0) (<= size limit))
        (assertion-violationf who "~s is not a size from 1 to ~s" size limit)))
    ;; pkcs5 1 turns off SP 800-132's lower bounds on salt, size and
    ;; iterations, which RFC 8018 does not have.
    (derive who pbkdf2-kdf size
      (list (make-param digest-key param-utf8-string (digest-algorithm-c-name a))
            (make-param pass-key param-octet-string password)
            (make-param salt-key param-octet-string salt)
            (make-param iter-key param-unsigned-integer (c-integer 8 iterations))
            (make-param pkcs5-key param-integer (c-integer 4 1)))))

  (define (digest=? a b)
    (define who 'digest=?)
    (check-bytevector who "first argument" a)
    (check-bytevector who "second argument" b)
    (let ([n (bytevector-length a)])
      (and (fx= n (bytevector-length b))
           (fx= 0 (if (fx< n collect-safe-size)
                      (crypto-memcmp a b n)
                      (call-locked (list a b)
                        (lambda ()
                          (crypto-memcmp/collect-safe (bytevector-address a 0) (bytevector-address b 0)
                            n))))))))

  (record-writer (record-type-descriptor digest-algorithm)
    (lambda (a p wr)
      (if (digest-algorithm-extendable? a)
          (fprintf p "#<digest-algorithm ~a ~a>" (digest-algorithm-name a) (digest-algorithm-size a))
          (fprintf p "#<digest-algorithm ~a>" (digest-algorithm-name a)))))

  (record-writer (record-type-descriptor digest-context)
    (lambda (c p wr)
      (fprintf p "#<digest-context ~a~a>" (if (digest-context-hmac? c) "hmac-" "")
        (digest-algorithm-name (digest-context-algorithm c))))))
