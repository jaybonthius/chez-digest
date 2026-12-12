(import (chezscheme) (test) (digest) (vectors))

(define (text s) (string->utf8 s))
(define (hex s) (hex->bytevector s))
(define (counting from to)
  (u8-list->bytevector (map (lambda (i) (fx+ from i)) (iota (fx+ (fx- to from) 1)))))

;; RFC 1321, appendix A.5.
(test "MD5"
  (for-each
    (lambda (entry)
      (check-equal? (hex (cdr entry)) (digest md5 (text (car entry)))))
    '(("" . "d41d8cd98f00b204e9800998ecf8427e")
      ("a" . "0cc175b9c0f1b6a831c399e269772661")
      ("abc" . "900150983cd24fb0d6963f7d28e17f72")
      ("message digest" . "f96b697d7cb7938d525a2f31aaf161d0")
      ("abcdefghijklmnopqrstuvwxyz" . "c3fcd3d76192e4007dfb496cca67e13b")
      ("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
       . "d174ab98d277d9f5a5611c2c9f419d9f")
      ("12345678901234567890123456789012345678901234567890123456789012345678901234567890"
       . "57edf4a22be3c955ac49da2e2107b67a"))))

;; RFC 7693, appendices A and B.
(test "BLAKE2"
  (check-equal?
    (hex "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923")
    (digest blake2b-512 (text "abc")))
  (check-equal?
    (hex "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982")
    (digest blake2s-256 (text "abc"))))

;; RFC 4231, section 4: key, data, then HMAC-SHA-224, -256, -384 and -512.
;; Test case 5 gives each tag's first 16 bytes.
(define rfc4231
  (list
    (list (make-bytevector 20 #x0b) (text "Hi There")
      "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22"
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
      "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
      "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854")
    (list (text "Jefe") (text "what do ya want for nothing?")
      "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44"
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
      "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
      "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737")
    (list (make-bytevector 20 #xaa) (make-bytevector 50 #xdd)
      "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea"
      "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
      "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27"
      "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb")
    (list (counting 1 25) (make-bytevector 50 #xcd)
      "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a"
      "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
      "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb"
      "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd")
    (list (make-bytevector 20 #x0c) (text "Test With Truncation")
      "0e2aea68a90c8d37c988bcdb9fca6fa8"
      "a3b6167473100ee06e0c796c2955552b"
      "3abf34c3503b2a23a46efc619baef897"
      "415fad6271580a531d4179bc891d87a6")
    (list (make-bytevector 131 #xaa) (text "Test Using Larger Than Block-Size Key - Hash Key First")
      "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e"
      "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
      "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
      "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598")
    (list (make-bytevector 131 #xaa)
      (text "This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.")
      "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1"
      "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
      "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e"
      "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58")))

(test "HMAC-SHA-2"
  (for-each
    (lambda (entry)
      (let ([key (car entry)] [data (cadr entry)])
        (for-each
          (lambda (a expected)
            (let ([expected (hex expected)])
              (check-equal? expected (bytevector-prefix (hmac a key data) (bytevector-length expected)))))
          (list sha224 sha256 sha384 sha512)
          (cddr entry))))
    rfc4231))

;; RFC 5869, appendix A: algorithm, key, salt, info, size, PRK, OKM. Test
;; case 7 leaves the salt out, which section 2.2 makes HashLen zero bytes;
;; an empty salt is the same HMAC key.
(define rfc5869
  (list
    (list sha256 (make-bytevector 22 #x0b) (counting 0 12) (counting #xf0 #xf9) 42
      "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
      "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865")
    (list sha256 (counting 0 #x4f) (counting #x60 #xaf) (counting #xb0 #xff) 82
      "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244"
      "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87")
    (list sha256 (make-bytevector 22 #x0b) (make-bytevector 0) (make-bytevector 0) 42
      "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04"
      "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8")
    (list sha1 (make-bytevector 11 #x0b) (counting 0 12) (counting #xf0 #xf9) 42
      "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243"
      "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896")
    (list sha1 (counting 0 #x4f) (counting #x60 #xaf) (counting #xb0 #xff) 82
      "8adae09a2a307059478d309b26c4115a224cfaf6"
      "0bd770a74d1160f7c9f12cd5912a06ebff6adcae899d92191fe4305673ba2ffe8fa3f1a4e5ad79f3f334b3b202b2173c486ea37ce3d397ed034c7f9dfeb15c5e927336d0441f4c4300e2cff0d0900b52d3b4")
    (list sha1 (make-bytevector 22 #x0b) (make-bytevector 0) (make-bytevector 0) 42
      "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01"
      "0ac1af7002b3d761d1e55298da9d0506b9ae52057220a306e07b6b87e8df21d0ea00033de03984d34918")
    (list sha1 (make-bytevector 22 #x0c) (make-bytevector 0) (make-bytevector 0) 42
      "2adccada18779e7c2077ad2eb19d3f3e731385dd"
      "2c91117204d745f3500d636a62f64f0ab3bae548aa53d423b0d1f27ebba6f5e5673a081d70cce7acfc48")))

(test "HKDF"
  (for-each
    (lambda (entry)
      (apply
        (lambda (a key salt info size prk okm)
          (check-equal? (hex prk) (hkdf-extract a key salt))
          (check-equal? (hex okm) (hkdf-expand a (hex prk) info size))
          (check-equal? (hex okm) (hkdf a key salt info size)))
        entry))
    rfc5869))

(test "HKDF with HashLen zero bytes for a salt"
  (let ([entry (list-ref rfc5869 6)])
    (check-equal? (hex (list-ref entry 5)) (hkdf-extract sha1 (list-ref entry 1) (make-bytevector 20 0)))))

;; RFC 6070, section 2, for PBKDF2-HMAC-SHA1, and RFC 7914, section 11, for
;; PBKDF2-HMAC-SHA-256: algorithm, password, salt, iterations, derived key.
(define pbkdf2-cases
  (list
    (list sha1 (text "password") (text "salt") 1 "0c60c80f961f0e71f3a9b524af6012062fe037a6")
    (list sha1 (text "password") (text "salt") 2 "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957")
    (list sha1 (text "password") (text "salt") 4096 "4b007901b765489abead49d926f721d065a429c1")
    (list sha1 (text "password") (text "salt") 16777216 "eefe3d61cd4da4e4e9945b3d6ba2158c2634e984")
    (list sha1 (text "passwordPASSWORDpassword") (text "saltSALTsaltSALTsaltSALTsaltSALTsalt") 4096
      "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038")
    (list sha1 (text "pass\x0;word") (text "sa\x0;lt") 4096 "56fa6aa75548099dcc37d7f03425e0c3")
    (list sha256 (text "passwd") (text "salt") 1
      "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
    (list sha256 (text "Password") (text "NaCl") 80000
      "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d")))

(test "PBKDF2"
  (for-each
    (lambda (entry)
      (apply
        (lambda (a password salt iterations expected)
          (let ([expected (hex expected)])
            (check-equal? expected (pbkdf2 a password salt iterations (bytevector-length expected)))))
        entry))
    pbkdf2-cases))
