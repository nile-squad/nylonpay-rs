//! Synchronous client-side validation and currency-aware phone normalization.

use uuid::Uuid;

use crate::errors::SdkError;
use crate::types::{
    CollectPaymentInput, CollectSms, CreateInvoiceInput, MakePayoutInput, MAX_INVOICE_ITEMS,
    SANDBOX_PROMPTS, SANDBOX_TEST_OUTCOMES, SMS_MESSAGE_MAX_LENGTH, SUPPORTED_CURRENCIES,
};

/// Dial code for a payment currency; unknown or blank currency defaults to Uganda (`256`).
pub fn dial_code_for_currency(currency: &str) -> &'static str {
    match currency.to_ascii_uppercase().as_str() {
        "CDF" => "243",
        "KES" => "254",
        "RWF" => "250",
        "TZS" => "255",
        "UGX" => "256",
        "XAF" => "242",
        "ZMW" => "260",
        _ => "256",
    }
}

/// Normalize a phone number to international digits without a leading `+`.
///
/// Strips whitespace and a leading `+`, expands 10-digit numbers starting with
/// `0` using the currency's dial code (dropping the `0`), and expands 9-digit
/// local numbers using the currency's dial code (keeping all 9 digits, so
/// Republic of Congo `061234567` on `XAF` becomes `242061234567`).
pub fn normalize_phone(phone: &str, currency: &str) -> String {
    let stripped: String = phone.chars().filter(|c| !c.is_whitespace()).collect();
    let without_plus = stripped.strip_prefix('+').unwrap_or(&stripped);
    let dial = dial_code_for_currency(currency);

    if without_plus.starts_with('0') && without_plus.len() == 10 {
        format!("{}{}", dial, &without_plus[1..])
    } else if without_plus.len() == 9 && without_plus.bytes().all(|b| b.is_ascii_digit()) {
        format!("{}{}", dial, without_plus)
    } else {
        without_plus.to_string()
    }
}

/// Return true when a normalized phone number consists of 9 to 15 ASCII digits.
pub fn is_valid_phone_format(phone: &str) -> bool {
    (9..=15).contains(&phone.len()) && phone.bytes().all(|b| b.is_ascii_digit())
}

/// Return true when `currency` is empty or `"UGX"` (case-insensitive).
pub fn is_ugx(currency: &str) -> bool {
    currency.trim().is_empty() || currency.eq_ignore_ascii_case("UGX")
}

/// Validate a floating-point amount from dynamic input and reject non-integers (Spec S20).
pub fn require_whole_amount(amount: f64) -> Result<i64, SdkError> {
    if !amount.is_finite() || amount.fract() != 0.0 {
        return Err(SdkError::validation("amount must be a whole number"));
    }
    if amount < (i64::MIN as f64) || amount > (i64::MAX as f64) {
        return Err(SdkError::validation("amount is out of range"));
    }
    Ok(amount as i64)
}

/// Validate a supported ISO 4217 currency code.
pub fn validate_currency(currency: &str) -> Result<(), SdkError> {
    if !currency.trim().is_empty()
        && SUPPORTED_CURRENCIES
            .iter()
            .any(|c| c.eq_ignore_ascii_case(currency))
    {
        return Ok(());
    }
    Err(SdkError::validation(format!(
        "Unsupported currency: {}",
        currency
    )))
}

/// Validate a collection or invoice amount (500 UGX floor; 1 for other currencies).
pub fn validate_collection_amount(amount: i64, currency: &str) -> Result<(), SdkError> {
    if amount <= 0 {
        return Err(SdkError::validation("amount must be a positive integer"));
    }
    if is_ugx(currency) && amount < 500 {
        return Err(SdkError::validation(
            "Collection amount must be at least 500 UGX",
        ));
    }
    Ok(())
}

/// Validate a payout amount (5000 UGX floor; 1 for other currencies).
pub fn validate_payout_amount(amount: i64, currency: &str) -> Result<(), SdkError> {
    if amount <= 0 {
        return Err(SdkError::validation("amount must be a positive integer"));
    }
    if is_ugx(currency) && amount < 5000 {
        return Err(SdkError::validation(
            "Payout amount must be at least 5000 UGX",
        ));
    }
    Ok(())
}

/// Validate an optional sandbox `testOutcome`.
pub fn validate_test_outcome(test_outcome: Option<&str>) -> Result<(), SdkError> {
    if let Some(value) = test_outcome {
        if !SANDBOX_TEST_OUTCOMES.contains(&value) {
            return Err(SdkError::validation(
                "testOutcome must be \"success\", \"fail\", or a Nylon failure code",
            ));
        }
    }
    Ok(())
}

/// Validate an optional sandbox `prompt` (`"pin"` only).
pub fn validate_sandbox_prompt(prompt: Option<&str>) -> Result<(), SdkError> {
    if let Some(value) = prompt {
        if !SANDBOX_PROMPTS.contains(&value) {
            return Err(SdkError::validation("prompt must be \"pin\""));
        }
    }
    Ok(())
}

/// Trim and validate an optional custom SMS message using UTF-16 code-unit length.
pub fn normalize_sms(sms: Option<&CollectSms>) -> Result<Option<CollectSms>, SdkError> {
    let Some(s) = sms else {
        return Ok(None);
    };
    let trimmed = s.message.trim();
    let utf16_len = trimmed.encode_utf16().count();
    if utf16_len == 0 || utf16_len > SMS_MESSAGE_MAX_LENGTH {
        return Err(SdkError::validation(format!(
            "sms.message must be 1 to {} characters",
            SMS_MESSAGE_MAX_LENGTH
        )));
    }
    Ok(Some(CollectSms {
        message: trimmed.to_string(),
    }))
}

/// Validate a supplied UUID reference using whole-string matching (Spec Invariant 32),
/// or generate a new UUID v4 when absent.
pub fn resolve_reference(reference: Option<&str>) -> Result<String, SdkError> {
    let Some(r) = reference else {
        return Ok(Uuid::new_v4().to_string());
    };
    if r.is_empty() {
        return Ok(Uuid::new_v4().to_string());
    }
    // Whole-string canonical 36-char hyphenated UUID check (rejects trailing newlines).
    if r.len() != 36 || !is_hyphenated_uuid(r) {
        return Err(SdkError::validation("reference must be a valid UUID"));
    }
    Ok(r.to_string())
}

fn is_hyphenated_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    for (i, &b) in bytes.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

/// Validate optional smart tags (max 10 tags, each 1 to 50 chars after trimming).
pub fn validate_tags(tags: Option<&[String]>) -> Result<(), SdkError> {
    if let Some(list) = tags {
        if list.len() > 10 {
            return Err(SdkError::validation("tags must not exceed 10"));
        }
        for tag in list {
            let trimmed = tag.trim();
            if trimmed.is_empty() || trimmed.len() > 50 {
                return Err(SdkError::validation(
                    "each tag must be between 1 and 50 characters",
                ));
            }
        }
    }
    Ok(())
}

/// Validate and normalize a collection input synchronously.
pub fn prepare_collect_input(input: &CollectPaymentInput) -> Result<CollectPaymentInput, SdkError> {
    validate_currency(&input.currency)?;
    let reference = resolve_reference(input.reference.as_deref())?;
    validate_collection_amount(input.amount, &input.currency)?;
    validate_test_outcome(input.test_outcome.as_deref())?;
    validate_sandbox_prompt(input.prompt.as_deref())?;
    validate_tags(input.tags.as_deref())?;

    if input.customer.name.trim().is_empty() {
        return Err(SdkError::validation("customer.name is required"));
    }
    if input.customer.phone_number.trim().is_empty() {
        return Err(SdkError::validation("customer.phoneNumber is required"));
    }
    if input.description.trim().is_empty() {
        return Err(SdkError::validation("description is required"));
    }

    let method = input
        .method
        .clone()
        .filter(|m| !m.trim().is_empty())
        .unwrap_or_else(|| "mobileMoney".to_string());
    if method == "bank" && input.bank.is_none() {
        return Err(SdkError::validation(
            "bank details are required when method is \"bank\"",
        ));
    }

    let normalized_phone = normalize_phone(&input.customer.phone_number, &input.currency);
    if !is_valid_phone_format(&normalized_phone) {
        return Err(SdkError::validation(format!(
            "Invalid phone number format: {}",
            input.customer.phone_number
        )));
    }
    let sms = normalize_sms(input.sms.as_ref())?;

    let mut prepared = input.clone();
    prepared.reference = Some(reference);
    prepared.method = Some(method);
    prepared.customer.phone_number = normalized_phone;
    prepared.sms = sms;
    Ok(prepared)
}

/// Validate and normalize a payout input synchronously.
pub fn prepare_payout_input(input: &MakePayoutInput) -> Result<MakePayoutInput, SdkError> {
    validate_currency(&input.currency)?;
    let reference = resolve_reference(input.reference.as_deref())?;
    validate_payout_amount(input.amount, &input.currency)?;
    validate_test_outcome(input.test_outcome.as_deref())?;
    validate_sandbox_prompt(input.prompt.as_deref())?;
    validate_tags(input.tags.as_deref())?;

    if input.customer.name.trim().is_empty() {
        return Err(SdkError::validation("customer.name is required"));
    }
    if input.customer.phone_number.trim().is_empty() {
        return Err(SdkError::validation("customer.phoneNumber is required"));
    }
    if input.description.trim().is_empty() {
        return Err(SdkError::validation("description is required"));
    }
    if input.destination.account_holder_name.trim().is_empty() {
        return Err(SdkError::validation(
            "destination.accountHolderName is required",
        ));
    }
    if input.destination.account_number.trim().is_empty() {
        return Err(SdkError::validation(
            "destination.accountNumber is required",
        ));
    }
    if input.destination.phone.trim().is_empty() {
        return Err(SdkError::validation("destination.phone is required"));
    }

    let normalized_customer_phone = normalize_phone(&input.customer.phone_number, &input.currency);
    if !is_valid_phone_format(&normalized_customer_phone) {
        return Err(SdkError::validation(format!(
            "Invalid phone number format: {}",
            input.customer.phone_number
        )));
    }
    let normalized_dest_phone = normalize_phone(&input.destination.phone, &input.currency);
    if !is_valid_phone_format(&normalized_dest_phone) {
        return Err(SdkError::validation(format!(
            "Invalid phone number format: {}",
            input.destination.phone
        )));
    }

    let mut prepared = input.clone();
    prepared.reference = Some(reference);
    prepared.customer.phone_number = normalized_customer_phone;
    prepared.destination.phone = normalized_dest_phone;
    Ok(prepared)
}

/// Validate an invoice creation input synchronously.
pub fn prepare_invoice_input(input: &CreateInvoiceInput) -> Result<CreateInvoiceInput, SdkError> {
    validate_currency(&input.currency)?;
    validate_collection_amount(input.amount, &input.currency)?;
    validate_tags(input.tags.as_deref())?;

    if input.customer_email.trim().is_empty() {
        return Err(SdkError::validation("customerEmail is required"));
    }

    if let Some(items) = &input.items {
        if items.is_empty() {
            return Err(SdkError::validation(
                "items must not be empty when provided",
            ));
        }
        if items.len() > MAX_INVOICE_ITEMS {
            return Err(SdkError::validation(format!(
                "items must not exceed {}",
                MAX_INVOICE_ITEMS
            )));
        }
        for item in items {
            if item.name.trim().is_empty() {
                return Err(SdkError::validation("item name is required"));
            }
            if item.quantity <= 0 {
                return Err(SdkError::validation(
                    "item quantity must be a positive integer",
                ));
            }
            if item.unit_price <= 0 {
                return Err(SdkError::validation(
                    "item unitPrice must be a positive integer",
                ));
            }
        }
    }

    let mut prepared = input.clone();
    if let Some(phone) = &input.customer_phone {
        if !phone.trim().is_empty() {
            let norm = normalize_phone(phone, &input.currency);
            if !is_valid_phone_format(&norm) {
                return Err(SdkError::validation(format!(
                    "Invalid phone number format: {}",
                    phone
                )));
            }
            prepared.customer_phone = Some(norm);
        }
    }
    Ok(prepared)
}
