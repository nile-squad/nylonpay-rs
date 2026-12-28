# Changelog

## 0.2.0

- `create_nylon_metrics` and `get_metrics`: every wallet in your business with its balance, totals, average processing times, monthly limit and accounts, the same figures as the balance card on your dashboard. It takes a key of the type **Metrics (read only)**, created under API Settings. Nylon Pay answers once every 5 minutes for each business; sooner returns `SdkErrorReason::RateLimit`. Amounts are decimal strings.
- Every input type implements `Default`, so you write the fields you use and end with `..Default::default()`.
- Implements Nylon Pay SDK Spec v2.10.0.

## 0.1.0

- Initial Rust SDK implementing Nylon Pay SDK Spec v2.9.1.
- RFC 8785 (JCS) canonical JSON with UTF-16 code-unit sorting verified against vectors V1-V7.
- All ten operations (`collect_payment`, `collect_payment_and_resolve`, `make_payout`, `make_payout_and_resolve`, `get_status`, `get_transaction`, `list_transactions`, `get_transactions_by_tag`, `verify_phone`, `create_invoice`) and standalone `verify_webhook_signature`.
- Event-driven `PaymentInstance` polling, `SdkHooks`, `ReachabilityTracker`, global `on_error`, thread-safe singleton `create_nylon_pay`, streaming 10 MB response cap, and dual HMAC-SHA-512 (v2) / HMAC-SHA-256 (v1) verification + `create_signature_v2`.
- Canonical security suite (S1-S21), integration suite (I1-I19), `SKILL.md`, and CI workflow.
