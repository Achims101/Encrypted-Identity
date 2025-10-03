;; Biometric Identity Verification  Smart Contract
;; A secure blockchain-based identity verification system that manages biometric
;; authentication through cryptographic hashing and distributed ledger technology.
;; This contract stores only cryptographic hashes of biometric data, never raw
;; biometric information, ensuring privacy and security compliance.

;; Contract administrator address
(define-constant contract-administrator tx-sender)

;; System configuration defaults
(define-constant default-verification-threshold u85)
(define-constant default-max-failures u5)
(define-constant template-validity-blocks u7776000)
(define-constant identifier-max-length u64)
(define-constant biometric-type-max-length u20)
(define-constant hash-required-length u32)

;; Error codes for system operations
(define-constant ERR-UNAUTHORIZED-ACCESS (err u100))
(define-constant ERR-INSUFFICIENT-PERMISSIONS (err u101))
(define-constant ERR-IDENTITY-NOT-FOUND (err u102))
(define-constant ERR-DUPLICATE-ENTRY-EXISTS (err u103))
(define-constant ERR-TEMPLATE-NOT-AVAILABLE (err u104))
(define-constant ERR-VERIFICATION-FAILED (err u106))
(define-constant ERR-DEVICE-NOT-AUTHORIZED (err u107))
(define-constant ERR-TEMPLATE-EXPIRED (err u109))
(define-constant ERR-ACCOUNT-SUSPENDED (err u111))
(define-constant ERR-PARAMETER-TOO-LONG (err u112))
(define-constant ERR-INVALID-PARAMETER (err u113))

;; System-wide configuration variables
(define-data-var system-enabled bool true)
(define-data-var verification-score-minimum uint default-verification-threshold)
(define-data-var failure-threshold-max uint default-max-failures)
(define-data-var template-expiry-blocks uint template-validity-blocks)

;; Identity profile storage - tracks user account status and metadata
(define-map identity-profiles
  { owner-address: principal }
  {
    is-active: bool,
    created-at-block: uint,
    suspended-until-block: uint,
    total-templates: uint
  }
)

;; Biometric template registry - stores cryptographic hashes and metadata
(define-map template-registry
  { owner-address: principal, template-id: (string-ascii 64) }
  {
    hash-value: (buff 32),
    biometric-type: (string-ascii 20),
    registered-at-block: uint,
    is-enabled: bool
  }
)

;; Device authorization registry - manages trusted verification devices
(define-map device-registry
  { owner-address: principal, device-id: (string-ascii 64) }
  {
    credential-hash: (buff 32),
    registered-at-block: uint,
    is-trusted: bool
  }
)

;; Verification audit log - immutable record of all verification attempts
(define-map verification-audit-log
  { log-id: uint }
  {
    user-address: principal,
    verified-at-block: uint,
    was-successful: bool,
    template-used: (string-ascii 64),
    device-used: (string-ascii 64)
  }
)

;; Counter for generating unique log entry identifiers
(define-data-var next-audit-log-id uint u1)

;; Validates that the caller is the contract administrator
(define-private (is-admin)
  (is-eq tx-sender contract-administrator)
)

;; Checks if a user's account is currently active
(define-private (is-account-active (user-address principal))
  (match (map-get? identity-profiles { owner-address: user-address })
    profile (get is-active profile)
    false
  )
)

;; Determines if a user account is currently under suspension
(define-private (is-currently-suspended (user-address principal))
  (match (map-get? identity-profiles { owner-address: user-address })
    profile (> (get suspended-until-block profile) burn-block-height)
    false
  )
)

;; Validates that a string parameter does not exceed maximum length
(define-private (is-valid-string-length (string-value (string-ascii 64)) (max-allowed uint))
  (<= (len string-value) max-allowed)
)

;; Validates biometric type parameter for both length and non-empty
(define-private (is-valid-biometric-type (bio-type (string-ascii 20)) (max-allowed uint))
  (and 
    (<= (len bio-type) max-allowed)
    (> (len bio-type) u0)
  )
)

;; Validates that a hash buffer matches the required length
(define-private (is-valid-hash-length (hash-data (buff 32)) (expected uint))
  (is-eq (len hash-data) expected)
)

;; Checks if a biometric template has exceeded its validity period
(define-private (has-template-expired (template-data { hash-value: (buff 32), biometric-type: (string-ascii 20), registered-at-block: uint, is-enabled: bool }))
  (let (
    (expiry-block (+ (get registered-at-block template-data) (var-get template-expiry-blocks)))
  )
    (> burn-block-height expiry-block)
  )
)

;; Enables or disables the entire verification system
(define-public (set-system-status (enabled bool))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (var-set system-enabled enabled)
    (ok true)
  )
)

;; Updates the minimum verification score threshold
(define-public (set-verification-threshold (new-threshold uint))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (and (>= new-threshold u50) (<= new-threshold u100)) ERR-INVALID-PARAMETER)
    (var-set verification-score-minimum new-threshold)
    (ok true)
  )
)

;; Creates a new identity profile for the calling user
(define-public (register-identity)
  (let ((caller-address tx-sender))
    (asserts! (var-get system-enabled) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-none (map-get? identity-profiles { owner-address: caller-address })) ERR-DUPLICATE-ENTRY-EXISTS)
    (map-set identity-profiles
      { owner-address: caller-address }
      {
        is-active: true,
        created-at-block: block-height,
        suspended-until-block: u0,
        total-templates: u0
      }
    )
    (ok true)
  )
)

;; Temporarily suspends a user's identity profile
(define-public (suspend-identity (target-address principal) (duration-blocks uint))
  (begin
    (asserts! (or (is-admin) (is-eq tx-sender target-address)) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (is-some (map-get? identity-profiles { owner-address: target-address })) ERR-IDENTITY-NOT-FOUND)
    (let ((current-profile (unwrap-panic (map-get? identity-profiles { owner-address: target-address }))))
      (map-set identity-profiles 
        { owner-address: target-address }
        (merge current-profile { 
          suspended-until-block: (+ burn-block-height duration-blocks)
        })
      )
    )
    (ok true)
  )
)

;; Registers a new biometric template hash for the calling user
(define-public (add-biometric-template 
  (template-id (string-ascii 64))
  (hash-value (buff 32))
  (biometric-type (string-ascii 20))
)
  (let ((caller-address tx-sender))
    (asserts! (var-get system-enabled) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-account-active caller-address) ERR-IDENTITY-NOT-FOUND)
    (asserts! (is-valid-string-length template-id identifier-max-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-valid-biometric-type biometric-type biometric-type-max-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-valid-hash-length hash-value hash-required-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-none (map-get? template-registry 
                        { owner-address: caller-address, template-id: template-id })) 
              ERR-DUPLICATE-ENTRY-EXISTS)
    
    (let ((current-profile (unwrap-panic (map-get? identity-profiles { owner-address: caller-address }))))
      (map-set template-registry
        { owner-address: caller-address, template-id: template-id }
        {
          hash-value: hash-value,
          biometric-type: biometric-type,
          registered-at-block: burn-block-height,
          is-enabled: true
        }
      )
      (map-set identity-profiles 
        { owner-address: caller-address }
        (merge current-profile {
          total-templates: (+ (get total-templates current-profile) u1)
        })
      )
    )
    (ok true)
  )
)

;; Deactivates a biometric template without deleting it
(define-public (deactivate-template 
  (owner-address principal)
  (template-id (string-ascii 64))
)
  (begin
    (asserts! (or (is-admin) (is-eq tx-sender owner-address)) ERR-INSUFFICIENT-PERMISSIONS)
    (asserts! (is-valid-string-length template-id identifier-max-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-some (map-get? template-registry 
                        { owner-address: owner-address, template-id: template-id })) 
              ERR-TEMPLATE-NOT-AVAILABLE)
    
    (let ((current-template (unwrap-panic (map-get? template-registry 
                                                  { owner-address: owner-address, template-id: template-id }))))
      (map-set template-registry 
        { owner-address: owner-address, template-id: template-id }
        (merge current-template { is-enabled: false })
      )
    )
    (ok true)
  )
)

;; Registers a trusted device for biometric verification
(define-public (authorize-device 
  (device-id (string-ascii 64))
  (credential-hash (buff 32))
)
  (let ((caller-address tx-sender))
    (asserts! (var-get system-enabled) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-account-active caller-address) ERR-IDENTITY-NOT-FOUND)
    (asserts! (is-valid-string-length device-id identifier-max-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-valid-hash-length credential-hash hash-required-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-none (map-get? device-registry 
                        { owner-address: caller-address, device-id: device-id })) 
              ERR-DUPLICATE-ENTRY-EXISTS)
    
    (map-set device-registry
      { owner-address: caller-address, device-id: device-id }
      {
        credential-hash: credential-hash,
        registered-at-block: burn-block-height,
        is-trusted: true
      }
    )
    (ok true)
  )
)

;; Records the outcome of a biometric verification attempt
(define-public (log-verification-result
  (user-address principal)
  (template-id (string-ascii 64))
  (device-id (string-ascii 64))
  (was-successful bool)
  (proof-hash (buff 32))
)
  (let ((log-entry-id (var-get next-audit-log-id)))
    (asserts! (var-get system-enabled) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-account-active user-address) ERR-IDENTITY-NOT-FOUND)
    (asserts! (not (is-currently-suspended user-address)) ERR-ACCOUNT-SUSPENDED)
    (asserts! (is-valid-string-length template-id identifier-max-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-valid-string-length device-id identifier-max-length) ERR-PARAMETER-TOO-LONG)
    (asserts! (is-valid-hash-length proof-hash hash-required-length) ERR-PARAMETER-TOO-LONG)
    
    (match (map-get? template-registry 
             { owner-address: user-address, template-id: template-id })
      template-data
      (begin
        (asserts! (get is-enabled template-data) ERR-TEMPLATE-NOT-AVAILABLE)
        (asserts! (not (has-template-expired template-data)) ERR-TEMPLATE-EXPIRED)
        
        (match (map-get? device-registry 
                 { owner-address: user-address, device-id: device-id })
          device-data
          (begin
            (asserts! (get is-trusted device-data) ERR-DEVICE-NOT-AUTHORIZED)
            
            (map-set verification-audit-log
              { log-id: log-entry-id }
              {
                user-address: user-address,
                verified-at-block: burn-block-height,
                was-successful: was-successful,
                template-used: template-id,
                device-used: device-id
              }
            )
            (var-set next-audit-log-id (+ log-entry-id u1))
            (ok log-entry-id)
          )
          ERR-DEVICE-NOT-AUTHORIZED
        )
      )
      ERR-TEMPLATE-NOT-AVAILABLE
    )
  )
)

;; Retrieves the identity profile for a given user
(define-read-only (get-identity-profile (user-address principal))
  (map-get? identity-profiles { owner-address: user-address })
)

;; Retrieves metadata for a specific biometric template
(define-read-only (get-template-info (user-address principal) (template-id (string-ascii 64)))
  (map-get? template-registry { owner-address: user-address, template-id: template-id })
)

;; Retrieves authorization status for a specific device
(define-read-only (get-device-info (user-address principal) (device-id (string-ascii 64)))
  (map-get? device-registry { owner-address: user-address, device-id: device-id })
)

;; Retrieves a specific verification log entry by ID
(define-read-only (get-audit-log-entry (log-id uint))
  (map-get? verification-audit-log { log-id: log-id })
)

;; Returns current system configuration parameters
(define-read-only (get-system-config)
  {
    system-enabled: (var-get system-enabled),
    verification-score-minimum: (var-get verification-score-minimum),
    failure-threshold-max: (var-get failure-threshold-max),
    template-expiry-blocks: (var-get template-expiry-blocks)
  }
)

;; Checks if a user's account is currently suspended
(define-read-only (check-suspension-status (user-address principal))
  (is-currently-suspended user-address)
)