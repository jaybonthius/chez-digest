(import (chezscheme) (test) (digest libcrypto))

(define (contains? text part)
  (let ([n (string-length part)] [m (string-length text)])
    (let loop ([i 0])
      (and (fx<= (fx+ i n) m)
           (or (string=? part (substring text i (fx+ i n)))
               (loop (fx+ i 1)))))))

(test "the error when nothing loads names every path tried"
  (let* ([names '("libchez-digest-nonesuch.so.3" "/nonesuch/libchez-digest-nonesuch.3.dylib")]
         [c (guard (c [#t c]) (open-first-shared-object 'digest names))])
    (check (error? c))
    (check-equal? 'digest (condition-who c))
    (let ([message (apply format (condition-message c) (condition-irritants c))])
      (check (contains? message "found no libcrypto to load"))
      (for-each (lambda (name) (check (contains? message name))) names))))

(define c-libraries '("libc.so.6" "/usr/lib/libSystem.B.dylib"))
(define other-libraries '("libm.so.6" "/usr/lib/libc++.1.dylib"))

(test "the first name that loads is the one loaded"
  (let ([c-library (open-first-shared-object 'digest c-libraries)]
        [other-library (open-first-shared-object 'digest other-libraries)])
    (check (not (= c-library other-library)))
    (check-equal? c-library
      (open-first-shared-object 'digest
        (append '("libchez-digest-nonesuch.so.3") c-libraries other-libraries)))))
