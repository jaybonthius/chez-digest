(library (digest libcrypto)
  (export
    open-first-shared-object

    evp-md-fetch evp-digest evp-digest/collect-safe
    evp-md-ctx-new evp-md-ctx-free evp-md-ctx-copy-ex evp-digest-init-ex2
    evp-digest-update evp-digest-update/collect-safe evp-digest-final-ex
    evp-digest-final-xof evp-digest-final-xof/collect-safe

    evp-mac-fetch evp-mac-ctx-new evp-mac-ctx-dup evp-mac-ctx-free evp-mac-ctx-set-params
    evp-mac-init evp-mac-init/collect-safe evp-mac-update evp-mac-update/collect-safe evp-mac-final

    evp-kdf-fetch evp-kdf-ctx-new evp-kdf-ctx-free evp-kdf-derive/collect-safe

    crypto-memcmp crypto-memcmp/collect-safe
    libcrypto-error-reason clear-libcrypto-errors!)
  (import (chezscheme))

  (define dlopen
    (begin
      (load-shared-object #f)
      (foreign-procedure "dlopen" (string int) uptr)))
  (define dlsym (foreign-procedure "dlsym" (uptr string) uptr))
  (define dlerror (foreign-procedure "dlerror" () string))

  ;; RTLD_NOW, the same on Linux and macOS, and the flag load-shared-object
  ;; passes.
  (define rtld-now 2)

  (define (open-first-shared-object who names)
    (let loop ([names names] [reasons '()])
      (if (null? names)
          (errorf who "found no libcrypto to load: ~{~a~^; ~}" (reverse reasons))
          (let ([handle (dlopen (car names) rtld-now)])
            (if (= handle 0)
                (loop (cdr names) (cons (dlerror) reasons))
                handle)))))

  ;; macOS's own libcrypto.dylib is LibreSSL, which aborts a process that
  ;; loads it by that name, so only Homebrew's and MacPorts' OpenSSL are
  ;; tried there. OpenSSL 3 comes first because their builds of H2O and curl
  ;; link it, so that a process using them and this library loads one
  ;; libcrypto.
  (define libcrypto
    (open-first-shared-object 'digest
      '("libcrypto.so.3" "libcrypto.so.4"
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib"
        "/usr/local/opt/openssl@3/lib/libcrypto.3.dylib"
        "/opt/local/libexec/openssl3/lib/libcrypto.3.dylib"
        "/opt/homebrew/opt/openssl@4/lib/libcrypto.4.dylib"
        "/usr/local/opt/openssl@4/lib/libcrypto.4.dylib"
        "/opt/local/libexec/openssl4/lib/libcrypto.4.dylib")))

  ;; Chez looks a name given to foreign-procedure up in every object loaded,
  ;; where another libcrypto may answer first; every entry here comes from
  ;; the one loaded above, or loading fails.
  (define (entry name)
    (let ([address (dlsym libcrypto name)])
      (when (= address 0) (errorf 'digest "~a" (dlerror)))
      address))

  (define evp-md-fetch (foreign-procedure (entry "EVP_MD_fetch") (uptr string uptr) uptr))
  (define evp-digest
    (foreign-procedure (entry "EVP_Digest")
      (ftype-scheme-object-pointer size_t u8* uptr uptr uptr) int))
  (define evp-digest/collect-safe
    (foreign-procedure __collect_safe (entry "EVP_Digest") (uptr size_t uptr uptr uptr uptr) int))
  (define evp-md-ctx-new (foreign-procedure (entry "EVP_MD_CTX_new") () uptr))
  (define evp-md-ctx-free (foreign-procedure (entry "EVP_MD_CTX_free") (uptr) void))
  (define evp-md-ctx-copy-ex (foreign-procedure (entry "EVP_MD_CTX_copy_ex") (uptr uptr) int))
  (define evp-digest-init-ex2 (foreign-procedure (entry "EVP_DigestInit_ex2") (uptr uptr uptr) int))
  (define evp-digest-update
    (foreign-procedure (entry "EVP_DigestUpdate") (uptr ftype-scheme-object-pointer size_t) int))
  (define evp-digest-update/collect-safe
    (foreign-procedure __collect_safe (entry "EVP_DigestUpdate") (uptr uptr size_t) int))
  (define evp-digest-final-ex (foreign-procedure (entry "EVP_DigestFinal_ex") (uptr u8* uptr) int))
  (define evp-digest-final-xof
    (foreign-procedure (entry "EVP_DigestFinalXOF") (uptr u8* size_t) int))
  (define evp-digest-final-xof/collect-safe
    (foreign-procedure __collect_safe (entry "EVP_DigestFinalXOF") (uptr uptr size_t) int))

  (define evp-mac-fetch (foreign-procedure (entry "EVP_MAC_fetch") (uptr string uptr) uptr))
  (define evp-mac-ctx-new (foreign-procedure (entry "EVP_MAC_CTX_new") (uptr) uptr))
  (define evp-mac-ctx-dup (foreign-procedure (entry "EVP_MAC_CTX_dup") (uptr) uptr))
  (define evp-mac-ctx-free (foreign-procedure (entry "EVP_MAC_CTX_free") (uptr) void))
  (define evp-mac-ctx-set-params
    (foreign-procedure (entry "EVP_MAC_CTX_set_params") (uptr u8*) int))
  (define evp-mac-init (foreign-procedure (entry "EVP_MAC_init") (uptr u8* size_t uptr) int))
  (define evp-mac-init/collect-safe
    (foreign-procedure __collect_safe (entry "EVP_MAC_init") (uptr uptr size_t uptr) int))
  (define evp-mac-update
    (foreign-procedure (entry "EVP_MAC_update") (uptr ftype-scheme-object-pointer size_t) int))
  (define evp-mac-update/collect-safe
    (foreign-procedure __collect_safe (entry "EVP_MAC_update") (uptr uptr size_t) int))
  (define evp-mac-final (foreign-procedure (entry "EVP_MAC_final") (uptr u8* uptr size_t) int))

  (define evp-kdf-fetch (foreign-procedure (entry "EVP_KDF_fetch") (uptr string uptr) uptr))
  (define evp-kdf-ctx-new (foreign-procedure (entry "EVP_KDF_CTX_new") (uptr) uptr))
  (define evp-kdf-ctx-free (foreign-procedure (entry "EVP_KDF_CTX_free") (uptr) void))
  (define evp-kdf-derive/collect-safe
    (foreign-procedure __collect_safe (entry "EVP_KDF_derive") (uptr uptr size_t uptr) int))

  (define crypto-memcmp (foreign-procedure (entry "CRYPTO_memcmp") (u8* u8* size_t) int))
  (define crypto-memcmp/collect-safe
    (foreign-procedure __collect_safe (entry "CRYPTO_memcmp") (uptr uptr size_t) int))

  (define err-get-error (foreign-procedure (entry "ERR_get_error") () unsigned-long))
  (define err-error-string-n
    (foreign-procedure (entry "ERR_error_string_n") (unsigned-long u8* size_t) void))
  (define clear-libcrypto-errors! (foreign-procedure (entry "ERR_clear_error") () void))

  ;; OpenSSL queues errors per thread, so the queue is emptied after each
  ;; failure: a later failure on this thread would otherwise report this one.
  (define (libcrypto-error-reason)
    (let ([code (err-get-error)])
      (clear-libcrypto-errors!)
      (and (not (= code 0))
           (let ([text (make-bytevector 256 0)])
             (err-error-string-n code text 256)
             (let loop ([n 0])
               (if (fx= (bytevector-u8-ref text n) 0)
                   (utf8->string (bytevector-truncate! text n))
                   (loop (fx+ n 1)))))))))
