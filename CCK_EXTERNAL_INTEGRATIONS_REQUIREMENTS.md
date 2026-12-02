# CCK External Integration Requirements

## Password recovery

Password recovery is **not implemented** in the current local product. It requires:

- An authorized email delivery provider and credential.
- A recovery-token signing secret separate from session secrets.
- A customer-facing recovery URL.
- Signed, short-lived, single-use recovery links.
- Delivery and token-consumption audit events.

Do not expose password-reset success for unknown users or expose reset tokens in browser, logs, or API responses.

## Whop billing

Missing external inputs:

- `WHOP_API_KEY` or configured `WHOP_COMPANY_API_KEY`
- `WHOP_WEBHOOK_SECRET`
- Valid monthly Whop plan ID
- Valid annual Whop plan ID
- Whop app/return URL configuration
- Authorized sandbox or live account access

Required before live checkout verification:

1. Create the exact plan IDs for Pro monthly and annual.
2. Configure the webhook endpoint in Whop.
3. Configure a secret used only for HMAC signature verification.
4. Run live sandbox checkout and signed webhook activation.
5. Verify cancellation, renewal, replay, and mismatch behavior.

Live entitlements must never be granted without verified provider evidence.

## Firebase/Google

Missing external inputs:

- Firebase project configuration
- Authorized Google sign-in providers
- Firebase/Google service credential or project configuration
- Firestore rules/project access where customer sync is enabled

Required before live sign-in claim:

1. Authorize redirect/origin configuration.
2. Verify Firebase RS256 ID-token exchange.
3. Verify tenant creation and workspace sync.
4. Verify Firestore read/write isolation.
5. Verify logout and session revocation.

## PostgreSQL production

Missing external inputs:

- Authorized `SUPABASE_DB_URL`
- Production CA certificate where required
- Runtime database role `cck_app_runtime`
- Migration authorization
- Backup and restore destination

No production migration or data access was performed.

## Email/password recovery

Missing external input:

- Email delivery provider and credential
- Recovery URL origin and signed token delivery configuration

Password recovery is not claimed as implemented until real email delivery and recovery-token lifecycle are verified.
