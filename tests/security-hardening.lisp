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

(defun assert-true (value description)
  (unless value
    (error "Assertion failed: ~A" description)))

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

(defun test-editor-source-authorization ()
  (let ((post (list (cons :user-id "owner")
		    (cons :coauthors (list (list (cons :--id "coauthor")))))))
    (dolist (user-id '("owner" "coauthor"))
      (let ((lw2.user-context:*current-userid* user-id))
	(assert-true (lw2-viewer::post-edit-authorized-p post)
		     (format nil "~A should be permitted to open the editor" user-id))))
    (dolist (user-id '(nil "outsider"))
      (let ((lw2.user-context:*current-userid* user-id))
	(assert-true (not (lw2-viewer::post-edit-authorized-p post))
		     (format nil "~A should not be permitted to open the editor" user-id))))))

(defun test-editor-source-cache-is-user-scoped ()
  (let ((guest-key
	  (let ((lw2.user-context:*current-userid* nil))
	    (lw2.backend::markdown-source-cache-key "post-id")))
	(owner-key
	  (let ((lw2.user-context:*current-userid* "owner"))
	    (lw2.backend::markdown-source-cache-key "post-id")))
	(other-key
	  (let ((lw2.user-context:*current-userid* "other"))
	    (lw2.backend::markdown-source-cache-key "post-id"))))
    (assert-true (null guest-key) "guests must not have an editor-source cache key")
    (assert-true owner-key "authenticated users should have an editor-source cache key")
    (assert-true (not (equal owner-key other-key))
		 "different users must not share editor-source cache entries")))

(defun make-test-site (uri backend)
  (make-instance 'lw2.sites:forum-site
		 :uri uri
		 :host uri
		 :secure nil
		 :title "Security test"
		 :description "Security test"
		 :backend backend))

(defun test-cache-directory-isolation ()
  (let* ((backend-a (make-instance 'lw2.backend-modules:backend-lmdb-cache
				   :cache-db-path "/tmp/"))
	 (backend-b (make-instance 'lw2.backend-modules:backend-lmdb-cache
				   :cache-db-path "/tmp/../tmp/"))
	 (site-a (make-test-site "a.invalid" backend-a))
	 (site-b (make-test-site "b.invalid" backend-b)))
    (assert-true
     (handler-case
	 (progn
	   (lw2.lmdb::validate-unique-cache-db-paths (list site-a site-b))
	   nil)
       (error () t))
     "distinct backends must not be allowed to share a canonical LMDB path")
    (lw2.lmdb::validate-unique-cache-db-paths
     (list site-a (make-test-site "alias.invalid" backend-a)))))

(defun test-background-refresh-is-backend-scoped ()
  (let* ((backend-a (make-instance 'lw2.backend-modules:backend-lmdb-cache
				   :cache-db-path "/tmp/a/"))
	 (backend-b (make-instance 'lw2.backend-modules:backend-lmdb-cache
				   :cache-db-path "/tmp/b/"))
	 (key-a (let ((lw2.context:*current-backend* backend-a))
		  (lw2.backend::cache-update-buffer-key "posts" "same-key")))
	 (key-b (let ((lw2.context:*current-backend* backend-b))
		  (lw2.backend::cache-update-buffer-key "posts" "same-key"))))
    (assert-true (not (equal key-a key-b))
		 "in-flight refresh buffers must be isolated by backend identity")))

(defun run-security-hardening-tests ()
  (test-notification-message-encoding)
  (test-cookie-security-attributes)
  (test-editor-source-authorization)
  (test-editor-source-cache-is-user-scoped)
  (test-cache-directory-isolation)
  (test-background-refresh-is-backend-scoped)
  (format t "~&Security hardening regression tests passed.~%")
  t)
