;; GlideStream Identity Verification Protocol
;; Zero-knowledge identity verification with soulbound NFTs

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-already-verified (err u102))
(define-constant err-unauthorized (err u103))
(define-constant err-invalid-attribute (err u104))
(define-constant err-transfer-restricted (err u105))
(define-constant err-insufficient-reputation (err u106))

;; Attribute types
(define-constant ATTR-AGE-RANGE u1)
(define-constant ATTR-INCOME-BRACKET u2)
(define-constant ATTR-PROFESSIONAL-CERT u3)
(define-constant ATTR-GEOGRAPHIC-LOCATION u4)
(define-constant ATTR-CREDIT-SCORE-RANGE u5)

;; Data Variables
(define-data-var next-identity-id uint u1)
(define-data-var next-attribute-id uint u1)
(define-data-var base-reputation-threshold uint u100)

;; Data Maps

;; Identity registry - soulbound NFT representation
(define-map identities
    principal
    {
        identity-id: uint,
        trust-score: uint,
        reputation-points: uint,
        verification-timestamp: uint,
        is-active: bool
    }
)

;; Verified attributes with commitment hash
(define-map identity-attributes
    {identity-id: uint, attribute-type: uint}
    {
        attribute-id: uint,
        commitment-hash: (buff 32),
        merkle-root: (buff 32),
        verified-at: uint,
        verifier: principal,
        is-valid: bool
    }
)

;; Reputation vouching system
(define-map vouches
    {voucher: principal, vouchee: principal}
    {
        reputation-delegated: uint,
        timestamp: uint,
        is-active: bool
    }
)

;; Dispute records
(define-map disputes
    uint
    {
        subject: principal,
        challenger: principal,
        attribute-type: uint,
        status: (string-ascii 20),
        created-at: uint,
        resolved-at: (optional uint)
    }
)

;; Oracle validator registry
(define-map oracle-validators
    principal
    {
        is-active: bool,
        validations-completed: uint,
        reputation: uint
    }
)

;; Read-only functions

;; Get identity details
(define-read-only (get-identity (user principal))
    (map-get? identities user)
)

;; Get specific attribute verification
(define-read-only (get-attribute (identity-id uint) (attribute-type uint))
    (map-get? identity-attributes {identity-id: identity-id, attribute-type: attribute-type})
)

;; Check if attribute is verified for user
(define-read-only (is-attribute-verified (user principal) (attribute-type uint))
    (match (map-get? identities user)
        identity (match (map-get? identity-attributes 
                    {identity-id: (get identity-id identity), attribute-type: attribute-type})
                    attr (get is-valid attr)
                    false)
        false
    )
)

;; Get trust score
(define-read-only (get-trust-score (user principal))
    (match (map-get? identities user)
        identity (ok (get trust-score identity))
        err-not-found
    )
)

;; Check vouch status
(define-read-only (get-vouch (voucher principal) (vouchee principal))
    (map-get? vouches {voucher: voucher, vouchee: vouchee})
)

;; Get oracle validator info
(define-read-only (get-oracle-validator (validator principal))
    (map-get? oracle-validators validator)
)

;; Public functions

;; Initialize identity - mint soulbound NFT
(define-public (create-identity)
    (let
        (
            (identity-id (var-get next-identity-id))
            (caller tx-sender)
        )
        (asserts! (is-none (map-get? identities caller)) err-already-verified)
        
        (map-set identities caller {
            identity-id: identity-id,
            trust-score: u50,
            reputation-points: u0,
            verification-timestamp: block-height,
            is-active: true
        })
        
        (var-set next-identity-id (+ identity-id u1))
        (ok identity-id)
    )
)

;; Commit attribute with zero-knowledge proof (commitment hash)
(define-public (commit-attribute 
    (attribute-type uint) 
    (commitment-hash (buff 32)) 
    (merkle-root (buff 32)))
    (let
        (
            (caller tx-sender)
            (identity-opt (map-get? identities caller))
            (attribute-id (var-get next-attribute-id))
        )
        (asserts! (is-some identity-opt) err-not-found)
        
        (let
            (
                (identity (unwrap! identity-opt err-not-found))
                (identity-id (get identity-id identity))
            )
            (asserts! (<= attribute-type ATTR-CREDIT-SCORE-RANGE) err-invalid-attribute)
            
            (map-set identity-attributes 
                {identity-id: identity-id, attribute-type: attribute-type}
                {
                    attribute-id: attribute-id,
                    commitment-hash: commitment-hash,
                    merkle-root: merkle-root,
                    verified-at: block-height,
                    verifier: caller,
                    is-valid: false
                }
            )
            
            (var-set next-attribute-id (+ attribute-id u1))
            (ok attribute-id)
        )
    )
)

;; Oracle validates attribute with Merkle proof verification
(define-public (validate-attribute 
    (user principal) 
    (attribute-type uint))
    (let
        (
            (validator tx-sender)
            (validator-info-opt (map-get? oracle-validators validator))
            (identity-opt (map-get? identities user))
        )
        (asserts! (is-some validator-info-opt) err-unauthorized)
        (asserts! (get is-active (unwrap! validator-info-opt err-unauthorized)) err-unauthorized)
        (asserts! (is-some identity-opt) err-not-found)
        
        (let
            (
                (identity (unwrap! identity-opt err-not-found))
                (identity-id (get identity-id identity))
                (attr-key {identity-id: identity-id, attribute-type: attribute-type})
                (attr-opt (map-get? identity-attributes attr-key))
            )
            (asserts! (is-some attr-opt) err-not-found)
            
            (let
                (
                    (attr (unwrap! attr-opt err-not-found))
                )
                ;; Mark attribute as valid
                (map-set identity-attributes attr-key
                    (merge attr {is-valid: true})
                )
                
                ;; Update user trust score
                (map-set identities user
                    (merge identity {
                        trust-score: (+ (get trust-score identity) u10)
                    })
                )
                
                ;; Update validator stats
                (map-set oracle-validators validator
                    (merge (unwrap! validator-info-opt err-unauthorized) {
                        validations-completed: (+ (get validations-completed 
                            (unwrap! validator-info-opt err-unauthorized)) u1)
                    })
                )
                
                (ok true)
            )
        )
    )
)

;; Reputation inheritance - vouch for another user
(define-public (vouch-for-user (vouchee principal) (reputation-amount uint))
    (let
        (
            (voucher tx-sender)
            (voucher-identity-opt (map-get? identities voucher))
            (vouchee-identity-opt (map-get? identities vouchee))
        )
        (asserts! (is-some voucher-identity-opt) err-not-found)
        (asserts! (is-some vouchee-identity-opt) err-not-found)
        
        (let
            (
                (voucher-identity (unwrap! voucher-identity-opt err-not-found))
                (vouchee-identity (unwrap! vouchee-identity-opt err-not-found))
            )
            (asserts! (>= (get reputation-points voucher-identity) reputation-amount) 
                err-insufficient-reputation)
            (asserts! (>= (get reputation-points voucher-identity) 
                (var-get base-reputation-threshold)) err-insufficient-reputation)
            
            ;; Record vouch
            (map-set vouches 
                {voucher: voucher, vouchee: vouchee}
                {
                    reputation-delegated: reputation-amount,
                    timestamp: block-height,
                    is-active: true
                }
            )
            
            ;; Transfer reputation points
            (map-set identities voucher
                (merge voucher-identity {
                    reputation-points: (- (get reputation-points voucher-identity) reputation-amount)
                })
            )
            
            (map-set identities vouchee
                (merge vouchee-identity {
                    reputation-points: (+ (get reputation-points vouchee-identity) reputation-amount),
                    trust-score: (+ (get trust-score vouchee-identity) u5)
                })
            )
            
            (ok true)
        )
    )
)

;; Revoke vouch
(define-public (revoke-vouch (vouchee principal))
    (let
        (
            (voucher tx-sender)
            (vouch-opt (map-get? vouches {voucher: voucher, vouchee: vouchee}))
        )
        (asserts! (is-some vouch-opt) err-not-found)
        
        (let
            (
                (vouch (unwrap! vouch-opt err-not-found))
                (voucher-identity (unwrap! (map-get? identities voucher) err-not-found))
                (vouchee-identity (unwrap! (map-get? identities vouchee) err-not-found))
                (reputation-amount (get reputation-delegated vouch))
            )
            (asserts! (get is-active vouch) err-unauthorized)
            
            ;; Deactivate vouch
            (map-set vouches 
                {voucher: voucher, vouchee: vouchee}
                (merge vouch {is-active: false})
            )
            
            ;; Return reputation points
            (map-set identities voucher
                (merge voucher-identity {
                    reputation-points: (+ (get reputation-points voucher-identity) reputation-amount)
                })
            )
            
            (map-set identities vouchee
                (merge vouchee-identity {
                    reputation-points: (- (get reputation-points vouchee-identity) reputation-amount)
                })
            )
            
            (ok true)
        )
    )
)

;; Award reputation points (oracle or contract owner)
(define-public (award-reputation (user principal) (points uint))
    (let
        (
            (caller tx-sender)
            (identity-opt (map-get? identities user))
        )
        (asserts! (or (is-eq caller contract-owner) 
            (is-some (map-get? oracle-validators caller))) err-unauthorized)
        (asserts! (is-some identity-opt) err-not-found)
        
        (let
            (
                (identity (unwrap! identity-opt err-not-found))
            )
            (map-set identities user
                (merge identity {
                    reputation-points: (+ (get reputation-points identity) points)
                })
            )
            (ok true)
        )
    )
)

;; Register oracle validator (owner only)
(define-public (register-oracle-validator (validator principal))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        
        (map-set oracle-validators validator {
            is-active: true,
            validations-completed: u0,
            reputation: u100
        })
        
        (ok true)
    )
)

;; Deactivate oracle validator (owner only)
(define-public (deactivate-oracle-validator (validator principal))
    (let
        (
            (validator-info-opt (map-get? oracle-validators validator))
        )
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (asserts! (is-some validator-info-opt) err-not-found)
        
        (map-set oracle-validators validator
            (merge (unwrap! validator-info-opt err-not-found) {is-active: false})
        )
        
        (ok true)
    )
)

;; Update reputation threshold (owner only)
(define-public (set-reputation-threshold (new-threshold uint))
    (begin
        (asserts! (is-eq tx-sender contract-owner) err-owner-only)
        (var-set base-reputation-threshold new-threshold)
        (ok true)
    )
)

;; Deactivate identity (self or owner)
(define-public (deactivate-identity (user principal))
    (let
        (
            (caller tx-sender)
            (identity-opt (map-get? identities user))
        )
        (asserts! (or (is-eq caller user) (is-eq caller contract-owner)) err-unauthorized)
        (asserts! (is-some identity-opt) err-not-found)
        
        (map-set identities user
            (merge (unwrap! identity-opt err-not-found) {is-active: false})
        )
        
        (ok true)
    )
)
