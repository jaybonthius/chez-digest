(library (digest)
  (export
    md5 sha1 sha224 sha256 sha384 sha512 sha512/224 sha512/256
    sha3-224 sha3-256 sha3-384 sha3-512 shake128 shake256 blake2b-512 blake2s-256
    digest-algorithm? digest-algorithm-name digest-algorithm-size digest-algorithm-block-size
    digest-algorithm-available?

    digest digest-port digest-file

    make-digest-context make-hmac-context digest-context? digest-context-algorithm
    digest-update! digest-copy digest-final!

    hmac hkdf hkdf-extract hkdf-expand pbkdf2

    digest=?)
  (import (chezscheme) (digest libcrypto))

  ;; A plain foreign call holds up every other thread's collection until it
  ;; returns. From this size of input, or of SHAKE's output, on, a call lets
  ;; other threads collect, with its bytevectors locked in place, which costs
  ;; about 150 ns more per call: 2% of SHA-256's time at 16 KiB, where
  ;; SHA3-512, the slowest, holds a plain call for under 50 microseconds.
  (define collect-safe-size 16384)

  ;; libcrypto holds HMAC key lengths, PBKDF2's salt length and PBKDF2's
  ;; output size in a C int; a longer one wraps and gives a wrong result or
  ;; a crash.
  (define libcrypto-int-limit (- (expt 2 31) 1))

  ;; OpenSSL 3.0 refuses a longer HKDF info, where later releases accept it;
  ;; refusing it on every libcrypto gives one answer everywhere.
  (define hkdf-info-limit 32768)

  ;; Freeing a context takes about 160 ns with interrupts off, so a call
  ;; frees a bounded number and a backlog of dropped contexts never holds up
  ;; other threads' collections for long.
  (define contexts-freed-per-call 256)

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

  (define-ftype ossl-param
    (struct
      [key uptr]
      [data-type unsigned-int]
      [data uptr]
      [data-size size_t]
      [return-size size_t]))

  (define param-integer 1)
  (define param-unsigned-integer 2)
  (define param-utf8-string 4)
  (define param-octet-string 5)
  (define param-unmodified (- (expt 2 (fx* 8 (foreign-sizeof 'size_t))) 1))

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
  ;; caller locks the rest. OpenSSL reads the array up to an entry whose key
  ;; is null, which the extra zeroed entry is.
  (define (make-param-array params)
    (let* ([size (fx* (fx+ (length params) 1) (ftype-sizeof ossl-param))]
           [array (make-immobile-bytevector size 0)]
           [entries (make-ftype-pointer ossl-param (object->reference-address array))])
      (let loop ([params params] [i 0])
        (unless (null? params)
          (let* ([p (car params)] [type (param-type p)] [data (param-data p)])
            (ftype-set! ossl-param (key) entries i (object->reference-address (param-key p)))
            (ftype-set! ossl-param (data-type) entries i type)
            (ftype-set! ossl-param (data) entries i (object->reference-address data))
            (ftype-set! ossl-param (data-size) entries i
              (if (fx= type param-utf8-string)
                  (fx- (bytevector-length data) 1)
                  (bytevector-length data)))
            (ftype-set! ossl-param (return-size) entries i param-unmodified)
            (loop (cdr params) (fx+ i 1)))))
      array))

  (define (raise-libcrypto-error who)
    (let ([reason (libcrypto-error-reason)])
      (if reason
          (errorf who "libcrypto failed: ~a" reason)
          (errorf who "libcrypto failed"))))

  (define evp-hmac
    (let ([mac (evp-mac-fetch 0 "HMAC" 0)])
      (when (= mac 0) (clear-libcrypto-errors!))
      mac))

  (define (make-hmac-template md c-name)
    (if (or (= evp-hmac 0) (= md 0))
        0
        (let ([ctx (evp-mac-ctx-new evp-hmac)])
          (cond
            [(= ctx 0) (clear-libcrypto-errors!) 0]
            [(fx= 1 (evp-mac-ctx-set-params ctx
                      (make-param-array (list (make-param digest-key param-utf8-string c-name)))))
             ctx]
            [else (clear-libcrypto-errors!) (evp-mac-ctx-free ctx) 0]))))

  ;; Fetched once for the life of the process: an implicit fetch on each
  ;; call costs as much again as hashing 64 bytes.
  (define (fetch-algorithm name openssl-name size block-size extendable?)
    (let* ([c-name (c-string openssl-name)]
           [md (evp-md-fetch 0 openssl-name 0)])
      (when (= md 0) (clear-libcrypto-errors!))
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

  (define evp-hkdf
    (let ([kdf (evp-kdf-fetch 0 "HKDF" 0)])
      (when (= kdf 0) (clear-libcrypto-errors!))
      kdf))

  (define evp-pbkdf2
    (let ([kdf (evp-kdf-fetch 0 "PBKDF2" 0)])
      (when (= kdf 0) (clear-libcrypto-errors!))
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

  (define (check-length who what bv limit)
    (unless (fx<= (bytevector-length bv) limit)
      (assertion-violationf who "the ~a is longer than libcrypto's limit of ~s bytes" what limit)))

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

  ;; The box holds libcrypto's context, 0 once finished, or #f while an
  ;; operation holds it.
  (define-record-type (digest-context make-context-record digest-context?) (nongenerative) (sealed #t)
    (fields (immutable algorithm context-algorithm) hmac? address-box))

  (define (free-context-address! hmac? address)
    (if hmac? (evp-mac-ctx-free address) (evp-md-ctx-free address)))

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
        (let loop ([n 0])
          (when (fx< n contexts-freed-per-call)
            (let ([c (dropped-contexts)])
              (when c
                (let ([address (unbox (digest-context-address-box c))])
                  (unless (eqv? address 0)
                    (free-context-address! (digest-context-hmac? c) address)))
                (loop (fx+ n 1))))))
        (mutex-release dropped-contexts-mutex))))

  ;; Called with interrupts off, so that libcrypto's context is owned by a
  ;; guarded record before a handler could escape and leak it.
  (define (guarded-context a hmac? address)
    (let ([c (make-context-record a hmac? (box address))])
      (dropped-contexts c)
      c))

  ;; libcrypto corrupts its memory when two threads use one context, so an
  ;; operation takes the context out of its box and a second thread finds
  ;; it gone. Interrupts stay off until it is put back, so that no handler
  ;; can escape and leave it out. box-cas! can fail spuriously on a weak
  ;; memory model such as arm64's, so a failure with the context still in
  ;; the box is retried.
  (define (claim-address! who c)
    (disable-interrupts)
    (let ([b (digest-context-address-box c)])
      (let retry ()
        (let ([address (unbox b)])
          (cond
            [(and address (not (eqv? address 0)))
             (if (box-cas! b address #f) address (retry))]
            [else
             (enable-interrupts)
             (if (eqv? address 0)
                 (assertion-violationf who "~s is finished" c)
                 (assertion-violationf who "~s is in use by another thread" c))])))))

  (define (release-address! c address)
    (set-box! (digest-context-address-box c) address)
    (enable-interrupts)
    (keep-live c))

  ;; Failures return 0 rather than raise, so that a caller can free
  ;; libcrypto's context first.
  (define (new-digest-address a)
    (let ([address (evp-md-ctx-new)])
      (cond
        [(= address 0) 0]
        [(fx= 1 (evp-digest-init-ex2 address (digest-algorithm-md a) 0)) address]
        [else (evp-md-ctx-free address) 0])))

  (define (new-hmac-address a key)
    (let ([address (evp-mac-ctx-dup (digest-algorithm-hmac-template a))] [n (bytevector-length key)])
      (cond
        [(= address 0) 0]
        [(fx= 1 (if (fx< n collect-safe-size)
                    (evp-mac-init address key n 0)
                    (call-locked (list key)
                      (lambda ()
                        (evp-mac-init/collect-safe address (bytevector-address key 0) n 0)))))
         address]
        [else (evp-mac-ctx-free address) 0])))

  (define (update-address hmac? address bv start end)
    (let ([n (fx- end start)])
      (if (fx< n collect-safe-size)
          (if hmac?
              (evp-mac-update address (make-ftype-scheme-object-pointer bv start) n)
              (evp-digest-update address (make-ftype-scheme-object-pointer bv start) n))
          (call-locked (list bv)
            (lambda ()
              (if hmac?
                  (evp-mac-update/collect-safe address (bytevector-address bv start) n)
                  (evp-digest-update/collect-safe address (bytevector-address bv start) n)))))))

  (define (final-address hmac? a address out)
    (let ([n (bytevector-length out)])
      (cond
        [hmac? (evp-mac-final address out 0 n)]
        [(not (digest-algorithm-extendable? a)) (evp-digest-final-ex address out 0)]
        [(fx< n collect-safe-size) (evp-digest-final-xof address out n)]
        [else
         (call-locked (list out)
           (lambda () (evp-digest-final-xof/collect-safe address (bytevector-address out 0) n)))])))

  (define (new-address a key)
    (if key (new-hmac-address a key) (new-digest-address a)))

  (define (new-context who a key)
    (free-dropped-contexts!)
    (or (with-interrupts-disabled
          (let ([address (new-address a key)])
            (and (not (= address 0)) (guarded-context a (and key #t) address))))
        (raise-libcrypto-error who)))

  (define (update! who c bv start end)
    (let* ([address (claim-address! who c)]
           [ok (update-address (digest-context-hmac? c) address bv start end)])
      (release-address! c address)
      (unless (fx= ok 1) (raise-libcrypto-error who))))

  (define (final! who c)
    (let* ([out (make-bytevector (digest-algorithm-size (context-algorithm c)))]
           [hmac? (digest-context-hmac? c)]
           [address (claim-address! who c)]
           [ok (final-address hmac? (context-algorithm c) address out)])
      (free-context-address! hmac? address)
      (release-address! c 0)
      (unless (fx= ok 1) (raise-libcrypto-error who))
      out))

  ;; A one-shot call keeps interrupts off from libcrypto's allocation to its
  ;; free, so no handler can escape and leak the context, which saves the
  ;; guarded record a context needs: a sixth of a 64-byte HMAC's time.
  (define (once who a key bv start end)
    (let* ([out (make-bytevector (digest-algorithm-size a))]
           [hmac? (and key #t)]
           [ok (with-interrupts-disabled
                 (let ([address (new-address a key)])
                   (if (= address 0)
                       0
                       (let ([ok (if (fx= 1 (update-address hmac? address bv start end))
                                     (final-address hmac? a address out)
                                     0)])
                         (free-context-address! hmac? address)
                         ok))))])
      (unless (fx= ok 1) (raise-libcrypto-error who))
      out))

  (define (check-context who c)
    (unless (digest-context? c)
      (assertion-violationf who "~s is not a digest context" c)))

  (define (make-digest-context a)
    (define who 'make-digest-context)
    (check-algorithm who a)
    (new-context who a #f))

  (define (make-hmac-context a key)
    (define who 'make-hmac-context)
    (check-hmac who a)
    (check-bytevector who "key" key)
    (check-length who "key" key libcrypto-int-limit)
    (new-context who a key))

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
    (let* ([a (context-algorithm c)]
           [context (claim-address! who c)]
           [copy (if (digest-context-hmac? c)
                     (let ([address (evp-mac-ctx-dup context)])
                       (and (not (= address 0)) (guarded-context a #t address)))
                     (let ([address (evp-md-ctx-new)])
                       (cond
                         [(= address 0) #f]
                         [(fx= 1 (evp-md-ctx-copy-ex address context))
                          (guarded-context a #f address)]
                         [else (evp-md-ctx-free address) #f])))])
      (release-address! c context)
      (or copy (raise-libcrypto-error who))))

  (define (digest-context-algorithm c)
    (check-context 'digest-context-algorithm c)
    (context-algorithm c))

  (define (digest-final! c)
    (define who 'digest-final!)
    (check-context who c)
    (final! who c))

  (define (digest-range who a bv start end)
    (if (digest-algorithm-extendable? a)
        (once who a #f bv start end)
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
    (let* ([c (new-context who a #f)]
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
    (unless (and (input-port? port) (binary-port? port) (not (port-closed? port)))
      (assertion-violationf who "~s is not an open binary input port" port))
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
       (check-length who "key" key libcrypto-int-limit)
       (check-bytevector who "data" bv)
       (check-range who bv start end)
       (once who a key bv start end)]))

  ;; libcrypto's error queue is per thread and shared with every other user
  ;; of libcrypto in the process, so an error another caller left unread
  ;; would otherwise be reported as this call's reason.
  (define (derive who kdf size params)
    (let* ([out (make-bytevector size)]
           [ok (call-locked (cons out (map param-data params))
                 (lambda ()
                   (clear-libcrypto-errors!)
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
    (check-kdf who evp-hkdf "HKDF")
    (check-bytevector who "key" key)
    (check-bytevector who "salt" salt)
    (check-length who "salt" salt libcrypto-int-limit)
    (check-bytevector who "info" info)
    (check-length who "info" info hkdf-info-limit)
    (check-size who size (fx* 255 (digest-algorithm-size a)))
    ;; RFC 5869 defines a size of 0, as the empty string; libcrypto refuses it.
    (if (fx= size 0)
        (make-bytevector 0)
        (derive who evp-hkdf size
          (cons* (make-param key-key param-octet-string key)
                 (make-param salt-key param-octet-string salt)
                 (make-param info-key param-octet-string info)
                 (hkdf-params a hkdf-extract-and-expand)))))

  (define (hkdf-extract a key salt)
    (define who 'hkdf-extract)
    (check-fixed-size who a)
    (check-kdf who evp-hkdf "HKDF")
    (check-bytevector who "key" key)
    (check-bytevector who "salt" salt)
    (check-length who "salt" salt libcrypto-int-limit)
    (derive who evp-hkdf (digest-algorithm-size a)
      (cons* (make-param key-key param-octet-string key)
             (make-param salt-key param-octet-string salt)
             (hkdf-params a hkdf-extract-only))))

  (define (hkdf-expand a prk info size)
    (define who 'hkdf-expand)
    (check-fixed-size who a)
    (check-kdf who evp-hkdf "HKDF")
    (check-bytevector who "pseudorandom key" prk)
    (check-length who "pseudorandom key" prk libcrypto-int-limit)
    (check-bytevector who "info" info)
    (check-length who "info" info hkdf-info-limit)
    (check-size who size (fx* 255 (digest-algorithm-size a)))
    (if (fx= size 0)
        (make-bytevector 0)
        (derive who evp-hkdf size
          (cons* (make-param key-key param-octet-string prk)
                 (make-param info-key param-octet-string info)
                 (hkdf-params a hkdf-expand-only)))))

  (define (pbkdf2 a password salt iterations size)
    (define who 'pbkdf2)
    (check-fixed-size who a)
    (check-kdf who evp-pbkdf2 "PBKDF2")
    (check-bytevector who "password" password)
    (check-length who "password" password libcrypto-int-limit)
    (check-bytevector who "salt" salt)
    (check-length who "salt" salt libcrypto-int-limit)
    (unless (and (fixnum? iterations) (fx> iterations 0))
      (assertion-violationf who "~s is not a positive fixnum" iterations))
    ;; RFC 8018's limit, (2^32 - 1) times the hash's size, is above
    ;; libcrypto's for every hash.
    (unless (and (fixnum? size) (fx<= 1 size libcrypto-int-limit))
      (assertion-violationf who "~s is not a size from 1 to ~s" size libcrypto-int-limit))
    ;; pkcs5 1 turns off SP 800-132's lower bounds on salt, size and
    ;; iterations, which RFC 8018 does not have.
    (derive who evp-pbkdf2 size
      (list (make-param digest-key param-utf8-string (digest-algorithm-c-name a))
            (make-param pass-key param-octet-string password)
            (make-param salt-key param-octet-string salt)
            (make-param iter-key param-unsigned-integer (c-integer 8 iterations))
            (make-param pkcs5-key param-integer (c-integer 4 1)))))

  (define (digest=? bv1 bv2)
    (define who 'digest=?)
    (check-bytevector who "first argument" bv1)
    (check-bytevector who "second argument" bv2)
    (let ([n (bytevector-length bv1)])
      (and (fx= n (bytevector-length bv2))
           (fx= 0 (if (fx< n collect-safe-size)
                      (crypto-memcmp bv1 bv2 n)
                      (call-locked (list bv1 bv2)
                        (lambda ()
                          (crypto-memcmp/collect-safe (bytevector-address bv1 0)
                            (bytevector-address bv2 0) n))))))))

  (record-writer (record-type-descriptor digest-algorithm)
    (lambda (a p wr)
      (if (digest-algorithm-extendable? a)
          (fprintf p "#<digest-algorithm ~a ~a>" (digest-algorithm-name a) (digest-algorithm-size a))
          (fprintf p "#<digest-algorithm ~a>" (digest-algorithm-name a)))))

  (record-writer (record-type-descriptor digest-context)
    (lambda (c p wr)
      (fprintf p "#<digest-context ~a~a>" (if (digest-context-hmac? c) "hmac-" "")
        (digest-algorithm-name (context-algorithm c))))))
