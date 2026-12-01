# Bank Management Application

A C++17 console application for practicing basic banking operations and file
handling. It supports account creation, deposits, withdrawals, and authenticated
balance inquiries.

## Security and scope

This is an educational, single-user local simulator - not a real banking system.
The `bank.db` file is encrypted with AES-256-GCM. A database passphrase is used
to derive its encryption key with PBKDF2-HMAC-SHA-256; each customer password
is separately salted and hashed with PBKDF2-HMAC-SHA-256. Password input is
hidden in an interactive terminal. Keep the database passphrase safe: there is
no recovery mechanism. Protect the computer and backups that contain `bank.db`.

The program does not provide production banking controls such as multi-user
authorization, audit trails, server-side protections, regulatory compliance, or
disaster recovery. Do not use it to store real customer data or manage real funds.
Run only one instance at a time to avoid overwriting concurrent changes. It
requires OpenSSL 1.1.1 or later.

## Build

With CMake and OpenSSL development files installed:

```powershell
cmake -S . -B build
cmake --build build --config Release
```

Run the generated `bank_management` executable from the directory where you want
the encrypted `bank.db` file to be stored. On first run, create a database
passphrase of at least 12 characters. On later runs, enter that passphrase to
unlock the database.

## Amounts

Amounts are stored as integer hundredths to avoid floating-point rounding. Use
positive values such as `25`, `25.5`, or `25.50`; the app displays the balance in
generic units because no currency is configured.
