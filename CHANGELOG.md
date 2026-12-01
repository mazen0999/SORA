# Mobile Shop PWA — 1.6.2

## Delivered
- Preserved the Arabic RTL interface and the existing sales, inventory, installment, electronic-service, dashboard, and reporting areas.
- Added Supabase Auth email/password account creation and sign-in.
- Added a shared per-shop data model with RLS and restricted viewer access to catalog/profile records only.
- Added Realtime refresh for shared records across signed-in devices.
- Made sale creation, sale edits/deletion, and purchase adjustments transactional with stock updates in PostgreSQL.
- Added automatic stock movement and audit logs, plus owner-facing screens to inspect both logs.
- Changed installment interest to annual simple interest on the balance after down payment: `remaining × annual_rate × months / 1200`.
- Repaired the PWA cache list and supplied the missing install icons.
- Added a Windows local server launcher and deployment guidance.

## Still pending
- Employee invitation and role-management screens.
- Dedicated cashbox and installment receipt/partial-payment ledger.
- Offline write queue with deferred synchronization.
- Direct provider APIs for Vodafone Cash, InstaPay, Fawry, Aman, and bill payments.
