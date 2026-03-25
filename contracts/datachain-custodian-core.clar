;; datachain-custodian-core

;; ========================================
;; SYSTEM ERROR RESPONSE CODES
;; ========================================
(define-constant ERR_ADDRESS_INVALID (err u310))
(define-constant ERR_BOOKMARK_EXISTS (err u311))
(define-constant ERR_BOOKMARK_MISSING (err u312))
(define-constant ERR_CREDENTIAL_MISMATCH (err u309))
(define-constant ERR_INVALID_LABEL (err u303))
(define-constant ERR_LOCATION_FAILED (err u306))
(define-constant ERR_MAGNITUDE_INVALID (err u304))
(define-constant ERR_OPERATION_UNAVAILABLE (err u307))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_RECORD_NONEXISTENT (err u301))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_VIEW_DENIED (err u308))

;; ========================================
;; PRIMARY AUTHORITY SETTINGS
;; ========================================
(define-constant PRIMARY_CONTROLLER tx-sender)

;; ========================================
;; STORAGE MECHANISM DEFINITIONS
;; ========================================
(define-data-var record-sequence-counter uint u0)

(define-map stellar-record-vault
  { record-id: uint }
  {
    record-label: (string-ascii 64),
    custodian: principal,
    magnitude-value: uint,
    genesis-block: uint,
    location-identifier: (string-ascii 32),
    metadata-text: (string-ascii 128),
    descriptor-set: (list 10 (string-ascii 32))
  }
)

(define-map viewer-authorization-vault
  { record-id: uint, viewer-address: principal }
  { 
    access-permitted: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

(define-map bookmark-tracking-vault
  { custodian: principal, record-id: uint }
  {
    bookmark-genesis: uint,
    bookmark-updated: uint
  }
)

;; ========================================
;; RECORD INITIALIZATION OPERATIONS
;; ========================================

(define-public (create-stellar-record (label (string-ascii 64)) (magnitude uint) (location (string-ascii 32)) 
                                      (metadata (string-ascii 128)) (descriptors (list 10 (string-ascii 32))))
  (let
    (
      (new-record-id (+ (var-get record-sequence-counter) u1))
    )
    (asserts! (> (len label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len label) u65) ERR_INVALID_LABEL)
    (asserts! (magnitude-acceptable? magnitude) ERR_MAGNITUDE_INVALID)
    (asserts! (> (len location) u0) ERR_LOCATION_FAILED)
    (asserts! (< (len location) u33) ERR_LOCATION_FAILED)
    (asserts! (> (len metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len metadata) u129) ERR_INVALID_LABEL)
    (asserts! (descriptor-list-valid? descriptors) ERR_INVALID_LABEL)

    (map-insert stellar-record-vault
      { record-id: new-record-id }
      {
        record-label: label,
        custodian: tx-sender,
        magnitude-value: magnitude,
        genesis-block: block-height,
        location-identifier: location,
        metadata-text: metadata,
        descriptor-set: descriptors
      }
    )

    (map-insert viewer-authorization-vault
      { record-id: new-record-id, viewer-address: tx-sender }
      { 
        access-permitted: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set record-sequence-counter new-record-id)
    (ok new-record-id)
  )
)

;; ========================================
;; RECORD MODIFICATION HANDLERS
;; ========================================

(define-public (update-record-data (record-id uint) (new-label (string-ascii 64)) (new-magnitude uint) 
                                   (new-location (string-ascii 32)) (new-metadata (string-ascii 128)) 
                                   (new-descriptors (list 10 (string-ascii 32))))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (is-eq (get custodian record-data) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-label) u65) ERR_INVALID_LABEL)
    (asserts! (magnitude-acceptable? new-magnitude) ERR_MAGNITUDE_INVALID)
    (asserts! (> (len new-location) u0) ERR_LOCATION_FAILED)
    (asserts! (< (len new-location) u33) ERR_LOCATION_FAILED)
    (asserts! (> (len new-metadata) u0) ERR_INVALID_LABEL)
    (asserts! (< (len new-metadata) u129) ERR_INVALID_LABEL)
    (asserts! (descriptor-list-valid? new-descriptors) ERR_INVALID_LABEL)

    (map-set stellar-record-vault
      { record-id: record-id }
      (merge record-data { 
        record-label: new-label, 
        magnitude-value: new-magnitude, 
        location-identifier: new-location, 
        metadata-text: new-metadata, 
        descriptor-set: new-descriptors 
      })
    )
    (ok true)
  )
)

;; ========================================
;; ACCESS PERMISSION CONTROLLERS
;; ========================================

(define-public (grant-view-authorization (record-id uint) (viewer principal))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (is-custodian? record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq viewer tx-sender)) ERR_CREDENTIAL_MISMATCH)

    (map-set viewer-authorization-vault
      { record-id: record-id, viewer-address: viewer }
      { 
        access-permitted: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (remove-view-authorization (record-id uint) (viewer principal))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
      (auth-data (unwrap! (map-get? viewer-authorization-vault { record-id: record-id, viewer-address: viewer }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (is-custodian? record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq viewer tx-sender)) ERR_CREDENTIAL_MISMATCH)

    (map-delete viewer-authorization-vault { record-id: record-id, viewer-address: viewer })

    (if (is-bookmarked? record-id viewer)
      (map-delete bookmark-tracking-vault { custodian: viewer, record-id: record-id })
      true
    )
    (ok true)
  )
)


;; ========================================
;; INTERNAL VALIDATION HELPERS
;; ========================================

(define-private (valid-address? (addr principal))
  (not (is-eq addr 'ST000000000000000000002AMW42H))
)

(define-private (record-exists? (record-id uint))
  (is-some (map-get? stellar-record-vault { record-id: record-id }))
)

(define-private (magnitude-acceptable? (magnitude uint))
  (and (> magnitude u0) (< magnitude u1000000000))
)

(define-private (descriptor-valid? (descriptor (string-ascii 32)))
  (and 
    (> (len descriptor) u0)
    (< (len descriptor) u33)
  )
)

(define-private (descriptor-list-valid? (descriptor-set (list 10 (string-ascii 32))))
  (and
    (> (len descriptor-set) u0)
    (<= (len descriptor-set) u10)
    (is-eq (len (filter descriptor-valid? descriptor-set)) (len descriptor-set))
  )
)

(define-private (is-custodian? (record-id uint) (custodian principal))
  (match (map-get? stellar-record-vault { record-id: record-id })
    record-data (is-eq (get custodian record-data) custodian)
    false
  )
)

(define-private (has-view-rights? (record-id uint) (viewer principal))
  (match (map-get? viewer-authorization-vault { record-id: record-id, viewer-address: viewer })
    auth-data (get access-permitted auth-data)
    false
  )
)

(define-private (is-bookmarked? (record-id uint) (custodian principal))
  (is-some (map-get? bookmark-tracking-vault { custodian: custodian, record-id: record-id }))
)

(define-private (fetch-magnitude (record-id uint))
  (default-to u0 
    (get magnitude-value 
      (map-get? stellar-record-vault { record-id: record-id })
    )
  )
)

;; ========================================
;; BOOKMARK COLLECTION FUNCTIONS
;; ========================================

(define-public (add-to-bookmarks (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (has-view-rights? record-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (not (is-bookmarked? record-id tx-sender)) ERR_BOOKMARK_EXISTS)

    (map-insert bookmark-tracking-vault
      { custodian: tx-sender, record-id: record-id }
      {
        bookmark-genesis: block-height,
        bookmark-updated: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; OWNERSHIP TRANSFER MECHANISMS
;; ========================================

(define-public (transfer-custodian (record-id uint) (new-custodian principal))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (is-custodian? record-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_CREDENTIAL_MISMATCH)
    (asserts! (valid-address? new-custodian) ERR_ADDRESS_INVALID)

    (map-set stellar-record-vault
      { record-id: record-id }
      (merge record-data { custodian: new-custodian })
    )

    (map-set viewer-authorization-vault
      { record-id: record-id, viewer-address: new-custodian }
      {
        access-permitted: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

(define-public (emergency-custodian-transfer (record-id uint) (new-custodian principal) (justification-text (string-ascii 64)))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
    )
    (asserts! (is-eq tx-sender PRIMARY_CONTROLLER) ERR_UNAUTHORIZED_ACTION)
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (valid-address? new-custodian) ERR_ADDRESS_INVALID)
    (asserts! (> (len justification-text) u0) ERR_INVALID_LABEL)
    (asserts! (< (len justification-text) u65) ERR_INVALID_LABEL)
    (asserts! (not (is-eq new-custodian (get custodian record-data))) ERR_CREDENTIAL_MISMATCH)

    (map-set stellar-record-vault
      { record-id: record-id }
      (merge record-data { custodian: new-custodian })
    )

    (map-set viewer-authorization-vault
      { record-id: record-id, viewer-address: new-custodian }
      {
        access-permitted: true,
        authorized-by: PRIMARY_CONTROLLER,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; ========================================
;; INTEGRITY VERIFICATION ROUTINES
;; ========================================

(define-public (verify-record-integrity (record-id uint))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
      (custodian-auth-data (map-get? viewer-authorization-vault { record-id: record-id, viewer-address: (get custodian record-data) }))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (is-custodian? record-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (asserts! (is-some custodian-auth-data) ERR_VIEW_DENIED)
    (asserts! (and (> (len (get record-label record-data)) u0) (< (len (get record-label record-data)) u65)) ERR_INVALID_LABEL)
    (asserts! (magnitude-acceptable? (get magnitude-value record-data)) ERR_MAGNITUDE_INVALID)
    (asserts! (and (> (len (get location-identifier record-data)) u0) (< (len (get location-identifier record-data)) u33)) ERR_LOCATION_FAILED)
    (asserts! (and (> (len (get metadata-text record-data)) u0) (< (len (get metadata-text record-data)) u129)) ERR_INVALID_LABEL)
    (asserts! (descriptor-list-valid? (get descriptor-set record-data)) ERR_INVALID_LABEL)

    (ok true)
  )
)

(define-public (perform-multilayer-verification (record-id uint) (auth-token uint) (operation-type (string-ascii 32)))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
      (auth-data (unwrap! (map-get? viewer-authorization-vault { record-id: record-id, viewer-address: tx-sender }) ERR_VIEW_DENIED))
      (hash-computed (+ record-id block-height (get magnitude-value record-data)))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (has-view-rights? record-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len operation-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len operation-type) u33) ERR_INVALID_LABEL)
    (asserts! (> auth-token u0) ERR_CREDENTIAL_MISMATCH)

    (asserts! (is-eq (mod hash-computed u1000) (mod auth-token u1000)) ERR_CREDENTIAL_MISMATCH)

    (map-set viewer-authorization-vault
      { record-id: record-id, viewer-address: tx-sender }
      (merge auth-data { authorization-height: block-height })
    )

    (ok hash-computed)
  )
)

;; ========================================
;; AUDIT TRAIL GENERATION
;; ========================================

(define-public (create-audit-entry (record-id uint) (action-type (string-ascii 32)) (audit-info (string-ascii 96)))
  (let
    (
      (record-data (unwrap! (map-get? stellar-record-vault { record-id: record-id }) ERR_RECORD_NONEXISTENT))
    )
    (asserts! (record-exists? record-id) ERR_RECORD_NONEXISTENT)
    (asserts! (has-view-rights? record-id tx-sender) ERR_VIEW_DENIED)
    (asserts! (> (len action-type) u0) ERR_INVALID_LABEL)
    (asserts! (< (len action-type) u33) ERR_INVALID_LABEL)
    (asserts! (> (len audit-info) u0) ERR_INVALID_LABEL)
    (asserts! (< (len audit-info) u97) ERR_INVALID_LABEL)

    (map-set viewer-authorization-vault
      { record-id: record-id, viewer-address: tx-sender }
      { 
        access-permitted: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

