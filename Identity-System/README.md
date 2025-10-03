# Biometric Identity Verification Protocol

A secure blockchain-based identity verification system that manages biometric authentication through cryptographic hashing and distributed ledger technology.

## Overview

This smart contract implements a privacy-preserving biometric identity verification system on the Stacks blockchain. The contract stores only cryptographic hashes of biometric data, never raw biometric information, ensuring compliance with privacy regulations and security best practices.

## Key Features

- Privacy-first design with hash-only storage
- Multi-device support for verification
- Comprehensive audit logging
- Template expiration management
- Account suspension capabilities
- Flexible system configuration

## Architecture

### Data Structures

**Identity Profiles**
- Tracks user account status and metadata
- Stores activation status, creation time, suspension state, and template count

**Template Registry**
- Stores cryptographic hashes of biometric templates
- Maintains biometric type, registration time, and enabled status

**Device Registry**
- Manages authorized verification devices
- Tracks device credentials and trust status

**Verification Audit Log**
- Immutable record of all verification attempts
- Captures user, timestamp, result, template, and device information

## Configuration Parameters

### Default Values

- Verification Threshold: 85%
- Maximum Failures: 5
- Template Validity: 7,776,000 blocks
- Maximum Identifier Length: 64 characters
- Maximum Biometric Type Length: 20 characters
- Required Hash Length: 32 bytes

### Configurable Settings

Administrators can modify:
- System enabled/disabled status
- Verification score minimum threshold (50-100%)
- Failure threshold maximum
- Template expiry duration

## Public Functions

### Identity Management

**register-identity**
```clarity
(register-identity)
```
Creates a new identity profile for the calling user. Returns success if profile is created.

**suspend-identity**
```clarity
(suspend-identity (target-address principal) (duration-blocks uint))
```
Temporarily suspends a user's identity profile. Can be called by admin or the account owner.

### Biometric Template Management

**add-biometric-template**
```clarity
(add-biometric-template (template-id (string-ascii 64)) (hash-value (buff 32)) (biometric-type (string-ascii 20)))
```
Registers a new biometric template hash. Validates all parameters and checks for duplicates.

**deactivate-template**
```clarity
(deactivate-template (owner-address principal) (template-id (string-ascii 64)))
```
Disables a biometric template without deleting it. Can be called by admin or template owner.

### Device Authorization

**authorize-device**
```clarity
(authorize-device (device-id (string-ascii 64)) (credential-hash (buff 32)))
```
Registers a trusted device for biometric verification. Associates device with user account.

### Verification Logging

**log-verification-result**
```clarity
(log-verification-result (user-address principal) (template-id (string-ascii 64)) (device-id (string-ascii 64)) (was-successful bool) (proof-hash (buff 32)))
```
Records the outcome of a verification attempt. Validates template and device authorization before logging.

### Administrative Functions

**set-system-status**
```clarity
(set-system-status (enabled bool))
```
Enables or disables the entire verification system. Admin only.

**set-verification-threshold**
```clarity
(set-verification-threshold (new-threshold uint))
```
Updates the minimum verification score threshold (50-100%). Admin only.

## Read-Only Functions

**get-identity-profile**
```clarity
(get-identity-profile (user-address principal))
```
Returns the identity profile for a given user.

**get-template-info**
```clarity
(get-template-info (user-address principal) (template-id (string-ascii 64)))
```
Returns metadata for a specific biometric template.

**get-device-info**
```clarity
(get-device-info (user-address principal) (device-id (string-ascii 64)))
```
Returns authorization status for a specific device.

**get-audit-log-entry**
```clarity
(get-audit-log-entry (log-id uint))
```
Retrieves a specific verification log entry.

**get-system-config**
```clarity
(get-system-config)
```
Returns current system configuration parameters.

**check-suspension-status**
```clarity
(check-suspension-status (user-address principal))
```
Checks if a user's account is currently suspended.

## Error Codes

- `u100` - ERR-UNAUTHORIZED-ACCESS: Caller lacks required permissions
- `u101` - ERR-INSUFFICIENT-PERMISSIONS: User cannot perform this action
- `u102` - ERR-IDENTITY-NOT-FOUND: Identity profile does not exist
- `u103` - ERR-DUPLICATE-ENTRY-EXISTS: Entry already exists in registry
- `u104` - ERR-TEMPLATE-NOT-AVAILABLE: Template not found or disabled
- `u106` - ERR-VERIFICATION-FAILED: Verification did not meet threshold
- `u107` - ERR-DEVICE-NOT-AUTHORIZED: Device is not trusted
- `u109` - ERR-TEMPLATE-EXPIRED: Template has exceeded validity period
- `u111` - ERR-ACCOUNT-SUSPENDED: Account is currently suspended
- `u112` - ERR-PARAMETER-TOO-LONG: Parameter exceeds maximum length
- `u113` - ERR-INVALID-PARAMETER: Parameter value is invalid

## Security Considerations

### Privacy Protection
- No raw biometric data is ever stored on-chain
- Only cryptographic hashes (32 bytes) are maintained
- Hash values are one-way functions preventing data reconstruction

### Access Control
- Contract administrator has elevated privileges
- Users control their own templates and devices
- Suspension can be self-imposed or admin-enforced

### Template Lifecycle
- Templates automatically expire after configured duration
- Expired templates cannot be used for verification
- Templates can be deactivated but not deleted (audit trail)

### Audit Trail
- All verification attempts are logged immutably
- Logs include timestamp, result, template, and device
- Sequential log IDs prevent tampering

## Usage Flow

### Initial Setup
1. User calls `register-identity` to create profile
2. User calls `authorize-device` to register trusted device
3. User calls `add-biometric-template` to register biometric hash

### Verification Process
1. Off-chain system performs biometric matching
2. System calls `log-verification-result` with outcome
3. Contract validates template, device, and account status
4. Result is recorded in immutable audit log

### Maintenance
1. Admin monitors system through read-only functions
2. Users can deactivate compromised templates
3. Admin can suspend accounts for security reasons
4. Templates automatically expire per configuration

## Deployment

The contract administrator is set to the deploying address (`tx-sender`) and cannot be changed after deployment. Ensure proper key management for the administrator account.