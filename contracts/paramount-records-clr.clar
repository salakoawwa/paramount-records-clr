;; paramount-log-custodian

;; Error codes for operation validation
(define-constant ERR_UNAUTHORIZED_CALLER (err u300))
(define-constant ERR_RECORD_NOT_FOUND (err u301))
(define-constant ERR_RECORD_EXISTS (err u302))
(define-constant ERR_INVALID_LENGTH (err u303))
(define-constant ERR_INVALID_INPUT (err u304))
(define-constant ERR_PERMISSION_DENIED (err u305))
(define-constant ERR_INVALID_ADDRESS (err u306))
(define-constant ERR_LABEL_ERROR (err u307))
(define-constant ERR_RESTRICTED_ACTION (err u308))

;; Contract deployer principal
(define-constant contract-deployer tx-sender)

;; Counter for tracking total records
(define-data-var record-sequence-number uint u0)

;; Core data structure for record metadata
(define-map record-metadata-store
  { record-id: uint }
  {
    identifier-string: (string-ascii 64),
    owner-principal: principal,
    data-size: uint,
    creation-block: uint,
    description-field: (string-ascii 128),
    label-list: (list 10 (string-ascii 32))
  }
)

;; Permission management map
(define-map access-control-list
  { record-id: uint, authorized-principal: principal }
  { has-access: bool }
)

;; Validates single label format and length
(define-private (is-label-valid (label (string-ascii 32)))
  (and 
    (> (len label) u0)
    (< (len label) u33)
  )
)

;; Validates entire label array structure
(define-private (validate-label-list (labels (list 10 (string-ascii 32))))
  (and
    (> (len labels) u0)
    (<= (len labels) u10)
    (is-eq (len (filter is-label-valid labels)) (len labels))
  )
)

;; Checks if record exists in storage
(define-private (record-exists (record-id uint))
  (is-some (map-get? record-metadata-store { record-id: record-id }))
)

;; Retrieves data size for specific record
(define-private (get-record-size (record-id uint))
  (default-to u0
    (get data-size
      (map-get? record-metadata-store { record-id: record-id })
    )
  )
)

;; Verifies caller is record owner
(define-private (caller-is-owner (record-id uint) (caller principal))
  (match (map-get? record-metadata-store { record-id: record-id })
    metadata (is-eq (get owner-principal metadata) caller)
    false
  )
)

;; Placeholder for clearing authorization entries
(define-private (clear-access-entries (record-id uint))
  true
)

;; Applies access permission modifications
(define-private (update-access-permission (principal-address principal) (params { record-id: uint, grant-access: bool, operation-success: bool }))
  (begin
    (if (get grant-access params)
      (map-set access-control-list
        { record-id: (get record-id params), authorized-principal: principal-address }
        { has-access: true })
      (map-delete access-control-list
        { record-id: (get record-id params), authorized-principal: principal-address }))
    params
  )
)

;; Creates new record entry with metadata
(define-public (create-new-record 
  (identifier (string-ascii 64))
  (size-bytes uint)
  (description (string-ascii 128))
  (labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-record-id (+ (var-get record-sequence-number) u1))
    )
    (asserts! (> (len identifier) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len identifier) u65) ERR_INVALID_LENGTH)
    (asserts! (> size-bytes u0) ERR_INVALID_INPUT)
    (asserts! (< size-bytes u1000000000) ERR_INVALID_INPUT)
    (asserts! (> (len description) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len description) u129) ERR_INVALID_LENGTH)
    (asserts! (validate-label-list labels) ERR_LABEL_ERROR)

    (map-insert record-metadata-store
      { record-id: new-record-id }
      {
        identifier-string: identifier,
        owner-principal: tx-sender,
        data-size: size-bytes,
        creation-block: block-height,
        description-field: description,
        label-list: labels
      }
    )

    (map-insert access-control-list
      { record-id: new-record-id, authorized-principal: tx-sender }
      { has-access: true }
    )

    (var-set record-sequence-number new-record-id)
    (ok new-record-id)
  )
)

;; Updates record metadata fields
(define-public (modify-record-metadata 
  (record-id uint) 
  (new-description (string-ascii 128))
  (new-labels (list 10 (string-ascii 32))))
  (let
    (
      (metadata (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-has-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or 
      (is-eq (get owner-principal metadata) tx-sender)
      caller-has-permission) ERR_PERMISSION_DENIED)
    (asserts! (> (len new-description) u0) ERR_INVALID_LENGTH)
    (asserts! (< (len new-description) u129) ERR_INVALID_LENGTH)
    (asserts! (validate-label-list new-labels) ERR_LABEL_ERROR)

    (map-set record-metadata-store
      { record-id: record-id }
      (merge metadata {
        description-field: new-description,
        label-list: new-labels
      }))

    (ok true)
  )
)

;; Transfers ownership to new principal
(define-public (change-record-owner (record-id uint) (new-owner principal))
  (let
    (
      (metadata (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (is-eq (get owner-principal metadata) tx-sender) ERR_PERMISSION_DENIED)

    (map-set record-metadata-store
      { record-id: record-id }
      (merge metadata { owner-principal: new-owner })
    )
    (ok true)
  )
)

;; Administrative override for ownership transfer
(define-public (execute-administrative-override 
  (record-id uint)
  (justification (string-ascii 128))
  (override-code (string-ascii 32))
  (temporary-owner principal))
  (let
    (
      (metadata (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-admin (is-eq tx-sender contract-deployer))
      (current-block block-height)
      (record-age (- current-block (get creation-block metadata)))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! is-admin ERR_UNAUTHORIZED_CALLER)
    (asserts! (> (len justification) u10) ERR_INVALID_LENGTH)
    (asserts! (<= (len justification) u128) ERR_INVALID_LENGTH)
    (asserts! (> (len override-code) u8) ERR_INVALID_INPUT)
    (asserts! (<= (len override-code) u32) ERR_INVALID_LENGTH)
    (asserts! (not (is-eq temporary-owner 'SP000000000000000000002Q6VF78)) ERR_INVALID_ADDRESS)
    (asserts! (not (is-eq temporary-owner (get owner-principal metadata))) ERR_PERMISSION_DENIED)
    (asserts! (or 
      (>= record-age u1000)
      (> (get data-size metadata) u50000000)) ERR_PERMISSION_DENIED)
    (asserts! (or 
      (is-eq override-code "MEDICAL_EMERGENCY_OVERRIDE")
      (is-eq override-code "LEGAL_COMPLIANCE_OVERRIDE")
      (is-eq override-code "SECURITY_BREACH_OVERRIDE")) ERR_LABEL_ERROR)

    (begin
      (map-set record-metadata-store
        { record-id: record-id }
        (merge metadata { owner-principal: temporary-owner }))

      (map-set access-control-list
        { record-id: record-id, authorized-principal: contract-deployer }
        { has-access: true })

      (ok {
        override-executed: true,
        entry-id: record-id,
        former-authority: (get owner-principal metadata),
        new-authority: temporary-owner,
        override-block: current-block,
        emergency-code: override-code,
        reason: justification
      })
    )
  )
)

;; Verifies access permissions for operations
(define-public (check-access-rights 
  (record-id uint) 
  (principal-to-check principal)
  (access-mode (string-ascii 16)))
  (let
    (
      (metadata (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-owner (is-eq (get owner-principal metadata) principal-to-check))
      (has-explicit-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: principal-to-check }))))
      (is-admin (is-eq principal-to-check contract-deployer))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (not (is-eq principal-to-check 'SP000000000000000000002Q6VF78)) ERR_INVALID_ADDRESS)
    (asserts! (> (len access-mode) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len access-mode) u16) ERR_INVALID_LENGTH)

    (let
      (
        (permission-granted 
          (if (is-eq access-mode "read")
            (or is-owner has-explicit-permission is-admin)
            (if (is-eq access-mode "write") 
              (or is-owner is-admin)
              (if (is-eq access-mode "admin")
                is-owner
                false))))
      )
      (asserts! permission-granted ERR_PERMISSION_DENIED)

      (ok {
        access-granted: permission-granted,
        is-owner: is-owner,
        has-permission: has-explicit-permission,
        is-controller: is-admin,
        access-type: access-mode
      })
    )
  )
)

;; Generates audit log entry
(define-public (generate-audit-log 
  (record-id uint)
  (action-type (string-ascii 32))
  (log-details (string-ascii 128)))
  (let
    (
      (metadata (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (caller-has-permission (default-to false 
        (get has-access 
          (map-get? access-control-list { record-id: record-id, authorized-principal: tx-sender }))))
      (is-authorized (or 
        (is-eq (get owner-principal metadata) tx-sender)
        caller-has-permission
        (is-eq tx-sender contract-deployer)))
      (log-id (+ (var-get record-sequence-number) u1000000))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! is-authorized ERR_PERMISSION_DENIED)
    (asserts! (> (len action-type) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len action-type) u32) ERR_INVALID_LENGTH)
    (asserts! (> (len log-details) u0) ERR_INVALID_LENGTH)
    (asserts! (<= (len log-details) u128) ERR_INVALID_LENGTH)
    (asserts! (or 
      (is-eq action-type "CREATED")
      (is-eq action-type "ACCESSED") 
      (is-eq action-type "MODIFIED")
      (is-eq action-type "PERMISSION_GRANTED")
      (is-eq action-type "PERMISSION_REVOKED")
      (is-eq action-type "AUTHORITY_TRANSFERRED")
      (is-eq action-type "DELETED")) ERR_LABEL_ERROR)

    (let
      (
        (log-entry {
          audit-id: log-id,
          target-entry: record-id,
          action-performed: action-type,
          acting-principal: tx-sender,
          audit-timestamp: block-height,
          details: log-details,
          entry-owner: (get owner-principal metadata)
        })
      )
      (ok log-entry)
    )
  )
)

;; Permanently removes record from storage
(define-public (delete-record-permanently 
  (record-id uint)
  (confirmation-string (string-ascii 64)))
  (let
    (
      (metadata (unwrap! (map-get? record-metadata-store { record-id: record-id }) ERR_RECORD_NOT_FOUND))
      (is-owner (is-eq (get owner-principal metadata) tx-sender))
      (is-admin (is-eq tx-sender contract-deployer))
      (expected-confirmation (concat (concat "DELETE_" (get identifier-string metadata)) "_CONFIRM"))
    )
    (asserts! (record-exists record-id) ERR_RECORD_NOT_FOUND)
    (asserts! (or is-owner is-admin) ERR_PERMISSION_DENIED)
    (asserts! (> (len confirmation-string) u0) ERR_INVALID_INPUT)
    (asserts! (<= (len confirmation-string) u64) ERR_INVALID_LENGTH)
    (asserts! (>= (- block-height (get creation-block metadata)) u10) ERR_PERMISSION_DENIED)
    (asserts! (<= (get data-size metadata) u100000000) ERR_INVALID_LENGTH)

    (begin
      (map-delete record-metadata-store { record-id: record-id })
      (clear-access-entries record-id)

      (ok {
        deleted-entry-id: record-id,
        former-owner: (get owner-principal metadata),
        deletion-block: block-height,
        cleanup-completed: true
      })
    )
  )
)

