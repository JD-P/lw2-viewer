(uiop:define-package #:lw2.images
  (:use #:cl #:iterate #:split-sequence #:lw2.conditions #:lw2.html-reader #:lw2.utils #:lw2.hash-utils #:lw2.lmdb)
  (:import-from #:alexandria #:when-let #:when-let*))

(in-package #:lw2.images)

(defparameter *wrapper-program* #+linux '("choom" "-n" "1000" "--") #-linux nil)

(sb-ext:defglobal *image-convert-semaphore* (sb-thread:make-semaphore :count 2))

(defparameter *maximum-image-download-bytes* (* 16 1024 1024))
(defparameter *maximum-image-convert-bytes* (* 8 1024 1024))

(defparameter *safe-image-mime-types*
  '("image/avif" "image/bmp" "image/gif" "image/heic" "image/heif"
    "image/jpeg" "image/png" "image/tiff" "image/vnd.microsoft.icon"
    "image/webp" "image/x-icon" "image/x-ms-bmp"))

(define-condition image-download-rejected (error)
  ((reason :initarg :reason :reader image-download-rejected-reason))
  (:report (lambda (condition stream)
             (format stream "Image download rejected: ~A"
                     (image-download-rejected-reason condition)))))

(defmacro run-program (program-args &rest lisp-args)
  `(sb-sys:with-deadline (:seconds 60)
     (uiop:run-program (append *wrapper-program* (list ,@program-args)) ,@lisp-args)))

(defun mime-type (image-filename)
  (run-program ("file" "--brief" "--mime-type" image-filename) :output (lambda (stream) (read-line stream))))

(defun image-statistics (image-filename)
  (let* ((result (with-semaphore (*image-convert-semaphore*)
		   (run-program ("convert" "-limit" "memory" "256MiB"
				   "-limit" "map" "512MiB"
				   "-limit" "disk" "1GiB"
				   "-limit" "area" "250MP"
				   image-filename "-format" "%w %h %[orientation]\\n" "info:")
				:output (lambda (stream)
					  (destructuring-bind (&optional width height orientation) (split-sequence #\Space (read-line stream))
					    (when (and orientation (ppcre:scan "^(?:Right|Left)" orientation))
					      (rotatef width height))
					    (let ((animation-frames 1))
					      (iter (while (read-line stream nil))
						    (incf animation-frames))
					      (alist :width (parse-integer width)
						     :height (parse-integer height)
						     :orientation orientation
						     :animation-frames animation-frames)))))))
	 (mime-type (mime-type image-filename)))
    (alist* :mime-type mime-type
	    result)))

(defun string-to-brightness (color-string)
  (let* ((color-value (parse-integer color-string :radix 16))
	 (bit-length (* 4 (length color-string)))
	 (color-brightness
	  (cond ((<= bit-length 32) ; 8 bits per channel
		 (+ (ldb (byte 8 (- bit-length 8)) color-value)
		    (ldb (byte 8 (- bit-length 16)) color-value)
		    (ldb (byte 8 (- bit-length 24)) color-value)))
		((<= bit-length 64) ; 16 bits per channel
		 (floor
		  (+ (ldb (byte 16 (- bit-length 16)) color-value)
		     (ldb (byte 16 (- bit-length 32)) color-value)
		     (ldb (byte 16 (- bit-length 48)) color-value))
		  256))))
	 (alpha
	  (cond ((= bit-length 32) ; 8 bit rgba
		 (ldb (byte 8 0) color-value))
		((= bit-length 64) ; 16 bit rgba
		 (floor (ldb (byte 16 0) color-value) 256))
		(t 255))))
    (floor (+ (* color-brightness alpha) (* 3 255 (- 255 alpha)))
	   255)))

(defun image-invertible (image-filename)
  (let ((histogram-list nil)
	(background-pixels 0)
	(background-brightness 0)
	(total-pixels 0)
	(total-brightness 0.0d0))
    (with-semaphore (*image-convert-semaphore*)
      (run-program ("convert" "-limit" "memory" "256MiB"
			      "-limit" "map" "512MiB"
			      "-limit" "disk" "1GiB"
			      "-limit" "area" "250MP"
			      image-filename "-format" "%c" "histogram:info:")
		   :output (lambda (stream)
			     (iterate (for line next (read-line stream nil))
				      (while line)
				      (multiple-value-bind (match? strings) (ppcre:scan-to-strings "^\\s*(\\d+):" line :sharedp t)
					(when match?
					  (let ((pixel-count (parse-integer (svref strings 0))))
					    (push pixel-count histogram-list)
					    (incf total-pixels pixel-count)
					    (multiple-value-bind (match? strings) (ppcre:scan-to-strings "#([0-9a-fA-F]+)" line :sharedp t)
					      (when match?
						(let ((brightness (string-to-brightness (svref strings 0))))
						  (incf total-brightness (* pixel-count (/ brightness (* 3 255.0d0))))
						  (when (> pixel-count background-pixels)
						    (setf background-pixels pixel-count
							  background-brightness brightness))))))))))))
    (setf histogram-list (sort histogram-list #'>))
    (let ((tenth (first (nthcdr 10 histogram-list))))
      (and histogram-list
	   (> (/ (float background-pixels) (float total-pixels)) 0.1)
	   (> (/ total-brightness total-pixels) 0.5d0)
	   (> background-brightness (* 3 192))
	   (or (not tenth)
	       (> (first histogram-list) (* 10 tenth)))))))

(defun invert-image (input output)
  (with-semaphore (*image-convert-semaphore*)
    (run-program ("convert" "-limit" "memory" "256MiB"
			    "-limit" "map" "512MiB"
			    "-limit" "disk" "1GiB"
			    "-limit" "area" "250MP"
			    input "-colorspace" "Lab" "-channel" "R" "-negate"
			    "-gamma" "2.2" "-colorspace" "sRGB" output))))

(defun image-uri-allowed-p (uri)
  (and (stringp uri)
       (handler-case
	   (let* ((parsed-uri (quri:uri uri))
		  (scheme (quri:uri-scheme parsed-uri))
		  (port (quri:uri-port parsed-uri)))
	     (and (quri:uri-host parsed-uri)
		  (not (quri:uri-userinfo parsed-uri))
		  (or (and (string-equal scheme "http") (= port 80))
		      (and (string-equal scheme "https") (= port 443)))))
	 (error () nil))))

(defun public-ip-address-p (address)
  (case (length address)
    (4
     (let ((a (aref address 0))
	   (b (aref address 1)))
       (not (or (= a 0)
		(= a 10)
		(= a 127)
		(and (= a 100) (<= 64 b 127))
		(and (= a 169) (= b 254))
		(and (= a 172) (<= 16 b 31))
		(and (= a 192) (= b 0))
		(and (= a 192) (= b 168))
		(and (= a 198) (<= 18 b 19))
		(and (= a 198) (= b 51) (= (aref address 2) 100))
		(and (= a 203) (= b 0) (= (aref address 2) 113))
		(>= a 224)))))
    (16
     (labels ((zero-prefix-p (end)
		(every #'zerop (subseq address 0 end)))
	      (ipv4-tail-public-p ()
		(public-ip-address-p (subseq address 12 16))))
       (not (or (every #'zerop address)
		(and (zero-prefix-p 15) (= (aref address 15) 1))
		(= (logand (aref address 0) #xfe) #xfc)
		(and (= (aref address 0) #xfe)
		     (not (zerop (logand (aref address 1) #x80))))
		(= (aref address 0) #xff)
		(and (= (aref address 0) #x20) (= (aref address 1) #x01)
		     (= (aref address 2) #x0d) (= (aref address 3) #xb8))
		(and (zero-prefix-p 10)
		     (= (aref address 10) #xff) (= (aref address 11) #xff)
		     (not (ipv4-tail-public-p)))
		(and (zero-prefix-p 12)
		     (not (ipv4-tail-public-p)))
		(and (= (aref address 0) #x00) (= (aref address 1) #x64)
		     (= (aref address 2) #xff) (= (aref address 3) #x9b)
		     (every #'zerop (subseq address 4 12))
		     (not (ipv4-tail-public-p)))
		(and (= (aref address 0) #x20) (= (aref address 1) #x02)
		     (not (public-ip-address-p (subseq address 2 6))))))))
    (otherwise nil)))

(defun assert-public-image-uri (uri)
  (unless (image-uri-allowed-p uri)
    (error 'image-download-rejected :reason "only absolute HTTP(S) URLs on their default ports are allowed"))
  (let* ((parsed-uri (quri:uri uri))
	 (host (string-right-trim "." (quri:uri-host parsed-uri))))
    (when (or (and (not (find #\. host)) (not (find #\: host)))
	      (ppcre:scan "(?i)(?:^|\\.)(?:localhost|local|internal)$" host))
      (error 'image-download-rejected :reason "local hostnames are not allowed"))
    (let ((addresses
	    (handler-case (usocket:get-hosts-by-name host)
	      (error () nil))))
      (unless (and addresses (every #'public-ip-address-p addresses))
	(error 'image-download-rejected :reason "the hostname does not resolve exclusively to public addresses"))
      (values uri addresses))))

(defun open-pinned-image-connection (uri address)
  (let* ((parsed-uri (quri:uri uri))
	 (host (quri:uri-host parsed-uri))
	 (socket (usocket:socket-connect address (quri:uri-port parsed-uri)
					 :timeout 30
					 :element-type '(unsigned-byte 8)))
	 (stream (usocket:socket-stream socket)))
    (if (string-equal (quri:uri-scheme parsed-uri) "https")
	(handler-case
	    (dexador.backend.usocket::make-ssl-stream
	     stream nil nil nil nil host nil)
	  (error (condition)
	    (close stream)
	    (error condition)))
	stream)))

(defun open-public-image-stream (uri &optional (redirects-left 5))
  (multiple-value-bind (uri addresses) (assert-public-image-uri uri)
    ;; Connect to the address we inspected.  Letting the HTTP client resolve
    ;; HOST again would leave a DNS-rebinding gap between validation and use.
    (let ((connection (open-pinned-image-connection uri (first addresses))))
      (multiple-value-bind (stream status headers)
	  (dex:get uri :stream connection :want-stream t :force-binary t
		   :keep-alive nil :use-connection-pool nil :proxy nil
		   :max-redirects 0 :connect-timeout 30 :read-timeout 30
		   :headers '((:accept . "image/*,*/*")))
	(cond
	  ((<= 200 status 299)
	   (values stream headers))
	  ((and (member status '(301 302 303 307 308))
		(plusp redirects-left)
		(gethash "location" headers))
	   (let ((redirect-uri
		   (quri:render-uri
		    (quri:merge-uris (quri:uri (gethash "location" headers))
				     (quri:uri uri)))))
	     (close stream)
	     (open-public-image-stream redirect-uri (1- redirects-left))))
	  (t
	   (close stream)
	   (error 'image-download-rejected
		  :reason (format nil "unexpected HTTP status ~D" status))))))))

(defun copy-image-stream (input output)
  (let ((buffer (make-array 65536 :element-type '(unsigned-byte 8)))
	(total 0))
    (loop for count = (read-sequence buffer input)
	  while (plusp count)
	  do (incf total count)
	     (when (> total *maximum-image-download-bytes*)
	       (error 'image-download-rejected
		      :reason (format nil "the response exceeds ~D bytes"
				      *maximum-image-download-bytes*)))
	     (write-sequence buffer output :end count))
    total))

(defun download-file (uri target)
  (sb-sys:with-deadline (:seconds 60)
    (let ((temporary-target (concatenate 'string target ".part"))
	  (completed nil))
      (unwind-protect
	   (multiple-value-bind (in-stream headers) (open-public-image-stream uri)
	     (with-open-stream (in-stream in-stream)
	       (let ((content-length
		       (ignore-errors
			 (parse-integer (gethash "content-length" headers)))))
		 (when (and content-length
			    (> content-length *maximum-image-download-bytes*))
		   (error 'image-download-rejected
			  :reason (format nil "Content-Length exceeds ~D bytes"
					  *maximum-image-download-bytes*)))
		 (with-open-file (out-stream temporary-target :direction :output
					    :if-exists :supersede
					    :element-type '(unsigned-byte 8))
		   (copy-image-stream in-stream out-stream))))
	     (uiop:rename-file-overwriting-target temporary-target target)
	     (setf completed t))
	(unless completed
	  (when (probe-file temporary-target)
	    (delete-file temporary-target)))))))

(defun download-file-with-wayback-fallback (uri target)
  (handler-case
      (download-file uri target)
    (image-download-rejected (c)
      (error c))
    (error (c)
      (let ((wayback-uri (lw2.legacy-archive:wayback-unmodified-url uri)))
	(if wayback-uri
	    (download-file wayback-uri target)
	    (error c))))))

(define-cache-database 'lw2.backend-modules:backend-lmdb-cache "dynamic-content-images" "cached-images")

(sb-ext:defglobal *image-threads* (make-hash-table :test 'equal :synchronized t))
(defparameter *current-version* 8)

(defun filename-to-uri (filename)
  (concatenate 'base-string "/proxy-assets/" filename))

(defun uri-to-pathname (uri)
  (concatenate 'base-string "www" uri))

(defun process-image (uri)
  (let* ((filename (multiple-value-bind (r1 r2) (city-hash:city-hash-128 (babel:string-to-octets uri)) (format nil "~32R" (dpb r1 (byte 64 64) r2))))
	 (proxy-uri (filename-to-uri filename))
	 (pathname (uri-to-pathname proxy-uri)))
    (download-file-with-wayback-fallback uri pathname)
    (let ((mime-type (mime-type pathname)))
      (unless (member mime-type *safe-image-mime-types* :test #'string-equal)
	(delete-file pathname)
	(error 'image-download-rejected
	       :reason (format nil "unsupported media type ~S" mime-type)))
      (if (with-open-file (stream pathname :element-type '(unsigned-byte 8))
	    (< (file-length stream) *maximum-image-convert-bytes*))
	  (let* ((image-statistics (image-statistics pathname))
		 (inverted-uri
		   (and (eq 1 (cdr (assoc :animation-frames image-statistics)))
			(image-invertible pathname)
			(concatenate 'base-string proxy-uri "-inverted")))
		 (inverted-pathname
		   (and inverted-uri (uri-to-pathname inverted-uri))))
	    (when inverted-uri
	      (invert-image pathname inverted-pathname))
	    (alist* :version *current-version*
		    :uri uri
		    :filename filename
		    :proxy-uri proxy-uri
		    :inverted-uri inverted-uri
		    image-statistics))
	  (alist :version *current-version*
		 :uri uri
		 :filename filename
		 :proxy-uri proxy-uri
		 :mime-type mime-type
		 :too-large t)))))

(defun image-uri-data (uri)
  (let ((key (hash-string uri)))
    (labels ((make-image-thread ()
	       (let ((thread
		      (sb-ext:with-locked-hash-table (*image-threads*)
			(or (gethash uri *image-threads*)
			    (setf (gethash uri *image-threads*)
				  (lw2.backend::make-thread-with-current-backend
				   (lambda ()
				     (log-and-ignore-errors ; FIXME figure out how to handle errors here
				      (unwind-protect
					   (let ((result (process-image uri)))
					     (cache-put "dynamic-content-images" key result :key-type :byte-vector :value-type :json)
					     (alist-bind ((filename string) (mime-type string)) result
							 (cache-put "cached-images" filename (alist :mime-type mime-type) :value-type :json))
					     result)
					(remhash uri *image-threads*))))
				   :name "image processing thread"))))))
		 (sb-thread:join-thread thread))))
      (let ((cached-data (cache-get "dynamic-content-images" key :key-type :byte-vector :value-type :json)))
	(alist-bind ((proxy-uri (or null simple-string))
		     (inverted-uri (or null simple-string))
		     (version))
		    cached-data
	  (if (and cached-data (eql version *current-version*)
		   proxy-uri (probe-file (uri-to-pathname proxy-uri))
		   (or (not inverted-uri) (probe-file (uri-to-pathname inverted-uri))))
	      cached-data
	      (make-image-thread)))))))

(defun dynamic-image (uri container-tag-name container-attributes img-attributes)
  (declare (simple-string uri container-tag-name))
  (unless (and (image-uri-allowed-p uri)
	       (member container-tag-name '("div" "figure" "p") :test #'string-equal))
    (return-from dynamic-image
      (dynamic-block-original-html)))
  (let ((image-data
	 (log-and-ignore-errors
	  (sb-sys:with-deadline (:seconds 5)
	    (image-uri-data uri)))))
    (alist-bind ((proxy-uri (or null simple-string))
		 (inverted-uri (or null simple-string))
		 (width (or null fixnum))
		 (height (or null fixnum)))
		image-data
      (labels ((write-attributes (attrs predicate stream)
		 (iter (for (attr . value) in attrs)
		       (declare (type (or null simple-string) attr value))
		       (when (and attr (funcall predicate attr))
			 (write-char #\Space stream)
			 (write-string attr stream)
			 (when value
			   (write-string "=\"" stream)
			   (plump:encode-entities value stream)
			   (write-char #\" stream)))))
	       (finish-tag (attrs predicate stream)
		 (write-attributes attrs predicate stream)
		 (write-char #\> stream)))
      (with-html-stream-output (:stream stream)
	(write-char #\< stream)
	(write-string container-tag-name stream)
	(when (and width height)
	  (write-char #\Space stream)
	  (format stream "style='--aspect-ratio: ~F; max-width: ~Dpx'"
		  (/ (float width)
		     (float height))
		  width))
	(finish-tag container-attributes
		    (lambda (attr)
		      (and (not (string-equal attr "style"))
			   (or (member attr '("class" "id" "lang" "role" "title")
				       :test #'string-equal)
			       (ppcre:scan "^aria-[a-z0-9-]+$" attr))))
		    stream)
	(let ((encoded-uri (plump:encode-entities uri))
	      (predicate (lambda (attr) (string-equal attr "alt"))))
	  (cond
	    (inverted-uri
	     (format stream "<picture class='invertible' data-original-src='~A'><source srcset='~A' media='~A'><img src='~A' loading='lazy'"
		      encoded-uri
		      inverted-uri
		      (lw2.resources:inverted-media-query)
		      (or proxy-uri encoded-uri))
	     (finish-tag img-attributes predicate stream)
	     (format stream "</picture>"))
	    (:otherwise
	      (format stream "<img src='~A' data-original-src='~A' loading='lazy'"
		      (or proxy-uri encoded-uri) encoded-uri)
	      (finish-tag img-attributes predicate stream))))
	(format stream "</~A>" container-tag-name))))))

