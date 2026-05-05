# Secure Authentication System with RBAC and Audit Logging (MySQL)

This project implements a secure, role-based authentication system using MySQL and modern cryptographic practices. 

## Data Protection Table

As per the requirements, here is the breakdown of how each user field is protected in the database:

| Field | Storage Method | Reason |
| :--- | :--- | :--- |
| **Full Name** | Encrypted (AES-256-GCM) | Personally Identifiable Information (PII) that must be readable by the application for display, but protected at rest against database leaks. Uses random IV for maximum security. |
| **Email** | Encrypted (AES-256-CBC, Deterministic) | PII that needs to be protected, but *must* be searchable/queryable (for login and registration checks). A static IV allows us to look up the encrypted value in MySQL. |
| **Password** | Hashed (Bcrypt, Cost 12) | Highly sensitive credential. Must never be reversible. Bcrypt provides strong protection against brute-force and rainbow table attacks. |
| **Contact Number**| Encrypted (AES-256-GCM) | PII. Like the full name, it needs to be decrypted for the user's profile view, but must be unreadable to an attacker who compromises the database. |
| **Address** | Encrypted (AES-256-GCM) | PII. Same reasoning as Full Name and Contact Number. |
| **Birthdate** | Encrypted (AES-256-GCM) | PII. Protected at rest with authenticated encryption. |
| **Security Question**| Plaintext | Not sensitive. The question itself is just a prompt and does not expose user data. |
| **Security Answer**| Hashed (Bcrypt, Cost 12) | Treated exactly like a password. Since we only need to verify if the user's input matches the stored answer (e.g., during account deletion), we hash it so it cannot be stolen and used elsewhere. |
| **Role** | Plaintext | Operational data required for database queries and logic (e.g., RBAC). Not considered sensitive PII. |

## Audit Logs

All sensitive actions are recorded in the `audit_logs` table. This includes:
- Registration
- Login (Success/Failed)
- Logout
- Profile Updates
- Account Deletion

Each log captures: User ID, User Email (plaintext for admin readability even if the user is deleted), Action, Status, Details, IP Address, and User Agent.

## Setup Instructions
1. Ensure MySQL is running locally.
2. The server will automatically create the `secure_auth_db` and tables upon the first query, or you can manually import `schema.sql`.
3. Run `npm install`
4. Run `npm run dev`
5. Visit `http://localhost:3000`
6. Make a POST request to `/api/admin/seed` to generate the initial Admin account.
