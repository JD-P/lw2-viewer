(uiop:define-package #:lw2.sanitizer-fuzz
  (:use #:cl)
  (:export #:run-sanitizer-fuzz-tests))

(in-package #:lw2.sanitizer-fuzz)

(defparameter *attack-corpus*
  '("<img src=x onerror=alert(1)>"
    "<IMG SRC=javascript:alert(1)>"
    "<img src='data:image/svg+xml,<svg onload=alert(1)>'>"
    "<img srcset='https://example.com/a 1x, javascript:alert(1) 2x'>"
    "<a href=javascript:alert(1)>x</a>"
    "<a href='javascript://x/%0aalert(1)'>x</a>"
    "<a href='java&#x0a;script:alert(1)'>x</a>"
    "<a href='&#106;&#97;&#118;&#97;&#115;&#99;&#114;&#105;&#112;&#116;&#58;alert(1)'>x</a>"
    "<a href='data:text/html,<script>alert(1)</script>'>x</a>"
    "<svg/onload=alert(1)>"
    "<svg><a href=javascript:alert(1)><text>x</text></a></svg>"
    "<math><mtext><img src=x onerror=alert(1)></mtext></math>"
    "<iframe srcdoc='<script>alert(1)</script>'></iframe>"
    "<object data='data:text/html,<script>alert(1)</script>'>x</object>"
    "<embed src='data:text/html,<script>alert(1)</script>'>"
    "<form action=javascript:alert(1)><button formaction=javascript:alert(2)>go</button></form>"
    "<input autofocus onfocus=alert(1)>"
    "<details open ontoggle=alert(1)>x</details>"
    "<marquee onstart=alert(1)>x</marquee>"
    "<video><source onerror=alert(1) src=x></video>"
    "<meta http-equiv=refresh content='0;url=javascript:alert(1)'>"
    "<link rel=stylesheet href='data:text/css,body{display:none}'>"
    "<base href='https://attacker.invalid/'>"
    "<template><img src=x onerror=alert(1)></template>"
    "<noscript><p title='</noscript><img src=x onerror=alert(1)>'>x"
    "<plaintext><img src=x onerror=alert(1)>"
    "<x-unknown onclick=alert(1)><b>kept text</b></x-unknown>"
    "<span style='background:url(javascript:alert(1));color:red'>x</span>"
    "<span style='background:u\\72l(https://attacker.invalid/x);color:blue'>x</span>"
    "<span style='background:image-set(\"https://attacker.invalid/x\");color:purple'>x</span>"
    "<span style='width:expression(alert(1));font-weight:bold'>x</span>"
    "<span style='--payload:url(https://attacker.invalid/x);color:green'>x</span>"
    "<style>@import 'https://attacker.invalid/x';</style><p>x</p>"
    "<table><svg><style><!--</style><img title='--><img src=x onerror=alert(1)>'>"
    "<math><mtext><table><mglyph><style><!--</style><img title='--><img src=x onerror=alert(1)>'>"
    "<div><blockquote><p data-elicit-id='abc'></p></blockquote></div>"))

(defparameter *forbidden-output-tags*
  '("applet" "base" "embed" "form" "frame" "frameset" "iframe" "input"
    "link" "math" "meta" "object" "portal" "svg" "template"))

(defparameter *random-tags*
  #("a" "b" "blockquote" "button" "code" "details" "div" "form" "iframe"
    "img" "math" "object" "p" "script" "span" "style" "svg" "table"
    "template" "textarea" "video" "x-unknown"))

(defparameter *random-attributes*
  #("action=javascript:alert(1)"
    "class='post-body spoiler'"
    "data-elicit-id='abc'"
    "data-iframe-widget-id='abc'"
    "formaction='javascript:alert(1)'"
    "href='https://example.com/path?q=1'"
    "href='javascript:alert(1)'"
    "href='java&#x0a;script:alert(1)'"
    "onclick='alert(1)'"
    "onerror='alert(1)'"
    "src='https://example.com/image.png'"
    "src='data:image/svg+xml,<svg onload=alert(1)>'"
    "srcdoc='<script>alert(1)</script>'"
    "srcset='javascript:alert(1) 1x'"
    "style='color:red;font-weight:bold'"
    "style='background:url(javascript:alert(1))'"
    "target='_blank' rel='opener'"
    "title='harmless'"))

(defparameter *random-text*
  #("" "alpha" "<" "&amp;" "1/2" "<!--comment-->" "\n" "x</p>y"
    "&#x3c;script&#x3e;alert(1)&#x3c;/script&#x3e;"))

(defun choose (vector)
  (aref vector (random (length vector))))

(defun random-html (&optional (depth 0))
  (if (or (> depth 4) (zerop (random 5)))
      (choose *random-text*)
      (let ((tag (choose *random-tags*))
	    (attribute-count (random 4)))
	(format nil "<~A~{ ~A~}>~A~:[</~A>~;~]"
		tag
		(loop repeat attribute-count collect (choose *random-attributes*))
		(concatenate 'string
			     (random-html (1+ depth))
			     (if (zerop (random 3)) (random-html (1+ depth)) ""))
		(zerop (random 5))
		tag))))

(defun unsafe-css-text-p (text)
  (or (find #\\ text)
      (ppcre:scan
       "(?i)(?:url\\s*\\(|expression\\s*\\(|@import|javascript\\s*:|vbscript\\s*:|data\\s*:|behavior\\s*:|-moz-binding)"
       text)))

(defun assert-safe-html (html)
  (let ((root (plump:parse html)))
    (plump:traverse
     root
     (lambda (node)
       (let ((tag (string-downcase (plump:tag-name node))))
	 (when (member tag *forbidden-output-tags* :test #'string=)
	   (error "Forbidden element <~A> survived in ~S" tag html))
	 (when (string= tag "script")
	   (unless (and (zerop (hash-table-count (plump:attributes node)))
			(ppcre:scan "^injectTOCCollapseToggleButton\\(\\)$"
				    (plump:text node)))
	     (error "Untrusted script survived in ~S" html)))
	 (when (string= tag "style")
	   (when (unsafe-css-text-p (plump:text node))
	     (error "Unsafe stylesheet survived in ~S" html)))
	 (maphash
	  (lambda (name value)
	    (let ((name (string-downcase name)))
	      (when (ppcre:scan "^on" name)
		(error "Event handler ~A survived in ~S" name html))
	      (when (member name '("action" "formaction" "srcdoc" "xlink:href")
			    :test #'string=)
		(error "Active attribute ~A survived in ~S" name html))
	      (when (and (string= name "style") (unsafe-css-text-p value))
		(error "Unsafe inline style survived in ~S" html))
	      (when (and (string= name "href")
			 (not (lw2.links:safe-link-p value)))
		(error "Unsafe href survived in ~S" html))
	      (when (and (string= name "src")
			 (not (lw2.links:safe-link-p value :image)))
		(error "Unsafe src survived in ~S" html))
	      (when (string= name "srcset")
		(error "Untrusted srcset survived in ~S" html))))
	  (plump:attributes node))))
     :test #'plump:element-p))
  t)

(defun sanitize-directly (html)
  (let ((root (plump:parse html)))
    (lw2.clean-html::sanitize-html-dom root)
    (plump:serialize root nil)))

(defun assert-reparse-safe (html)
  (assert-safe-html html)
  (assert-safe-html (sanitize-directly html))
  t)

(defun test-link-policy ()
  (dolist (link '("https://example.com/x" "http://example.com/x" "/relative" "#fragment"
		  "mailto:user@example.com" "tel:+15551234567"))
    (unless (lw2.links:safe-link-p link)
      (error "Safe link rejected: ~S" link)))
  (dolist (link '("javascript:alert(1)" "JAVASCRIPT:alert(1)"
		  " javascript:alert(1)" "javascript:alert(1) "
		  "javascript://x/alert(1)" "data:text/html,x"
		  "file:///etc/passwd" "https://user:pass@example.com/x"
		  "java\nscript:alert(1)"))
    (when (lw2.links:safe-link-p link)
      (error "Unsafe link accepted: ~S" link)))
  (dolist (link '("https://example.com/x.png" "http://example.com/x.png" "/image.png"))
    (unless (lw2.links:safe-link-p link :image)
      (error "Safe image reference rejected: ~S" link)))
  (dolist (link '("data:image/png;base64,AAAA" "file:///tmp/x" "ftp://example.com/x"))
    (when (lw2.links:safe-link-p link :image)
      (error "Unsafe image reference accepted: ~S" link))))

(defun test-image-proxy-policy ()
  (dolist (uri '("https://example.com/image.png" "http://example.com/image.png"))
    (unless (lw2.images::image-uri-allowed-p uri)
      (error "Safe proxy URI rejected: ~S" uri)))
  (dolist (uri '("/relative.png" "data:image/png;base64,AAAA" "file:///etc/passwd"
		 "ftp://example.com/x" "http://example.com:8080/x"
		 "https://user:pass@example.com/x"))
    (when (lw2.images::image-uri-allowed-p uri)
      (error "Unsafe proxy URI accepted: ~S" uri)))
  (dolist (address '(#(127 0 0 1) #(10 0 0 1) #(169 254 169 254)
		     #(172 16 0 1) #(192 168 0 1) #(0 0 0 0)
		     #(224 0 0 1)
		     #(0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1)
		     #(252 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1)
		     #(254 128 0 0 0 0 0 0 0 0 0 0 0 0 0 1)
		     #(0 0 0 0 0 0 0 0 0 0 255 255 127 0 0 1)
		     #(0 0 0 0 0 0 0 0 0 0 0 0 127 0 0 1)
		     #(0 100 255 155 0 0 0 0 0 0 0 0 127 0 0 1)
		     #(32 2 127 0 0 1 0 0 0 0 0 0 0 0 0 1)))
    (when (lw2.images::public-ip-address-p address)
      (error "Private address accepted: ~S" address)))
  (dolist (address '(#(1 1 1 1) #(8 8 8 8) #(93 184 216 34)
		     #(38 6 71 0 71 0 0 0 0 0 0 0 0 0 17 17)))
    (unless (lw2.images::public-ip-address-p address)
      (error "Public address rejected: ~S" address)))
  (dolist (uri '("http://localhost/x" "http://metadata/x"))
    (handler-case
	(progn
	  (lw2.images::assert-public-image-uri uri)
	  (error "Local proxy target accepted: ~S" uri))
      (lw2.images::image-download-rejected ())))
  (when (member "image/svg+xml" lw2.images::*safe-image-mime-types*
		:test #'string-equal)
    (error "Active SVG media type was allowlisted"))
  (let ((lw2.images::*maximum-image-download-bytes* 3)
	(input (flexi-streams:make-in-memory-input-stream
		(make-array 4 :element-type '(unsigned-byte 8)
			      :initial-contents '(1 2 3 4))))
	(output (flexi-streams:make-in-memory-output-stream)))
    (handler-case
	(progn
	  (lw2.images::copy-image-stream input output)
	  (error "Oversized image stream was accepted"))
      (lw2.images::image-download-rejected ())))
  t)

(defun test-encoding-construction ()
  (let* ((payload "\"'><script>alert(1)</script>&")
	 (encoded (lw2.html-reader:encode-entities payload))
	 (root (plump:parse (format nil "<p title=\"~A\">~A</p>" encoded encoded)))
	 (node (plump:first-child root)))
    (unless (and (string= (plump:attribute node "title") payload)
		 (string= (plump:text node) payload))
      (error "Entity encoder failed to preserve inert text"))))

(defun call-with-fuzz-backend-stubs (function)
  (let ((get-elicit-question-title
	  (symbol-function 'lw2.backend::get-elicit-question-title)))
    (unwind-protect
	 (progn
	   (setf (symbol-function 'lw2.backend::get-elicit-question-title)
		 (lambda (question-id)
		   (declare (ignore question-id))
		   "Fuzz question"))
	   (funcall function))
      (setf (symbol-function 'lw2.backend::get-elicit-question-title)
	    get-elicit-question-title))))

(defun run-sanitizer-fuzz-tests (&key (iterations 2000))
  (call-with-fuzz-backend-stubs
   (lambda ()
     (let ((*random-state* (sb-ext:seed-random-state 274177)))
       (test-link-policy)
       (test-image-proxy-policy)
       (test-encoding-construction)
       (lw2.sites:with-site-context ((first lw2.sites:*sites*) :request nil)
	 (dolist (attack *attack-corpus*)
	   (assert-reparse-safe (sanitize-directly attack))
	   (assert-reparse-safe (lw2.clean-html:clean-html attack)))
	 (dotimes (i iterations)
	   (let* ((input (random-html))
		  (sanitized (sanitize-directly input)))
	     (handler-case
		 (progn
		   (assert-reparse-safe sanitized)
		   (when (zerop (mod i 20))
		     (assert-reparse-safe (lw2.clean-html:clean-html input))))
	       (error (condition)
		 (error "Fuzz case ~D failed.~%Input: ~S~%Sanitized: ~S~%Cause: ~A"
			i input sanitized condition))))))
       (format t "~&Sanitizer fuzz tests passed (~D generated cases, ~D attacks).~%"
	       iterations (length *attack-corpus*)))))
  t)
