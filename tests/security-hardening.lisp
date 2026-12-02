(uiop:define-package #:lw2.security-hardening-tests
  (:use #:cl)
  (:export #:run-security-hardening-tests))

(in-package #:lw2.security-hardening-tests)

(defun assert-contains (needle haystack)
  (unless (search needle haystack :test #'char-equal)
    (error "Expected ~S to contain ~S" haystack needle)))

(defun assert-not-contains (needle haystack)
  (when (search needle haystack :test #'char-equal)
    (error "Expected ~S not to contain ~S" haystack needle)))

(defun test-notification-message-encoding ()
  (let* ((payload "<img src=x onerror=alert(1)>")
	 (output
	   (with-output-to-string (stream)
	     (lw2-viewer::write-index-items-to-html
	      stream
	      (list (list (cons :message payload)))))))
    (assert-contains "&lt;img" output)
    (assert-not-contains "<img" output)
    (let ((root (plump:parse output)))
      (unless (zerop (length (plump:get-elements-by-tag-name root "img")))
	(error "Notification markup survived encoding: ~S" output)))))

(defun rendered-cookie-header (name &rest options)
  (let ((hunchentoot:*reply* (make-instance 'hunchentoot::reply))
	(lw2.context:*current-site* (first lw2.sites:*sites*)))
    (apply #'lw2-viewer::set-cookie name "test-value" options)
    (let ((cookie (cdr (assoc name (hunchentoot::cookies-out hunchentoot:*reply*)
			      :test #'string=))))
      (unless cookie
	(error "Cookie ~S was not added to the response" name))
      (hunchentoot::stringify-cookie cookie))))

(defun test-cookie-security-attributes ()
  (dolist (name '("lw2-auth-token" "lw2-status" "session-token" "flood-auth"))
    (let ((header (rendered-cookie-header name)))
      (assert-contains "; SameSite=Lax" header)
      (assert-contains "; HttpOnly" header)))
  (dolist (name '("prefs" "push"))
    (let ((header (rendered-cookie-header name :http-only nil)))
      (assert-contains "; SameSite=Lax" header)
      (assert-not-contains "; HttpOnly" header))))

(defun run-security-hardening-tests ()
  (test-notification-message-encoding)
  (test-cookie-security-attributes)
  (format t "~&Notification encoding and cookie security tests passed.~%")
  t)
