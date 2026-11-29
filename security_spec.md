# Firestore Security Specification — NusaShield AI-SAST

## 1. Data Invariants
1. **Default-Deny Catch-All**: Seluruh dokumen dan koleksi selain path yang diizinkan secara eksplisit ditolak (`allow read, write: if false`).
2. **PII Isolation & Ownership**: Koleksi `/users/{userId}` hanya boleh dibaca (`get`) oleh pemilik dokumen (`request.auth != null && request.auth.uid == userId`). Operasi `list` diblokir mutlak (`allow list: if false`) untuk mencegah enumerasi email/instansi auditor lain.
3. **Authentication & Identity Binding**: Pada `create`, `uid` di dalam payload harus identik dengan `userId` path dan `request.auth.uid`, serta `email` harus sesuai dengan `request.auth.token.email`.
4. **Anti Privilege Escalation**: `role` dikunci mutlak ke nilai `'Application Security Auditor'` dan tidak dapat diubah pada `update`.
5. **Immutable Fields & Temporal Integrity**: `uid`, `email`, `role`, dan `createdAt` bersifat immutable setelah `create`. `createdAt` dan `updatedAt` harus menggunakan `request.time` (server timestamp).
6. **Strict Keys & Size Limits**: Seluruh field string memiliki batas `.size()` minimum dan maksimum untuk mencegah Resource Poisoning / Denial of Wallet, dan seluruh write dibatasi melalui `hasAll` / `hasOnly` serta `affectedKeys().hasOnly(...)`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. **Unauthenticated Read (`get` `/users/uid123`)**: `request.auth == null` -> DENIED.
2. **Cross-Tenant PII Read (`get` `/users/otherUid` as `uid123`)**: `request.auth.uid != userId` -> DENIED.
3. **Collection Enumeration (`list` `/users`)**: `allow list: if false` -> DENIED.
4. **Identity Spoofing on Create**: `create` `/users/uid123` as `uid123` with `{ uid: "uid999", ... }` -> DENIED (`data.uid == request.auth.uid`).
5. **Email Spoofing on Create**: `create` `/users/uid123` as `uid123` (`token.email = "a@b.id"`) with `{ email: "admin@kominfo.go.id", ... }` -> DENIED (`incoming().email == request.auth.token.email`).
6. **Self-Assigned Privilege Escalation**: `create` `/users/uid123` with `{ role: "SuperAdmin", ... }` -> DENIED (`data.role == 'Application Security Auditor'`).
7. **Shadow / Ghost Field Injection**: `create` or `update` `/users/uid123` with extra `{ isAdmin: true }` -> DENIED (`hasOnly` & `affectedKeys().hasOnly`).
8. **Missing Required Field**: `create` `/users/uid123` omitting `organization` -> DENIED (`hasAll`).
9. **Client Timestamp Forgery**: `create` or `update` `/users/uid123` with client-supplied `Date` instead of `request.time` -> DENIED (`== request.time`).
10. **Immutable Field Tampering on Update**: `update` `/users/uid123` attempting to change `createdAt`, `uid`, `email`, or `role` -> DENIED.
11. **Value Poisoning / Size Exhaustion**: `update` `/users/uid123` with `organization` string of length 5,000 chars or empty `name` -> DENIED (`size() >= 2 && size() <= 160`).
12. **Unauthorized Deletion & ID Poisoning**: `delete` `/users/uid123` -> DENIED (`allow delete: if false`), or `get` `/users/bad$id` -> DENIED (`isValidId`).
