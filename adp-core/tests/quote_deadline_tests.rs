use adp_core::*;

const ISSUED: u64 = 1_000;

fn policy() -> QuoteDeadlinePolicy {
    QuoteDeadlinePolicy {
        payment_window_secs: 1_800,
        min_confirmation_window_secs: 86_400,
        max_confirmation_window_secs: 604_800,
    }
}

fn draft(policy: &QuoteDeadlinePolicy) -> (SignedQuote, Vec<PaymentLeg>) {
    let destination = RefundDestination {
        endpoint: "buyer@example.com".into(),
        min_sendable_msat: 1,
        max_sendable_msat: 20_000,
    };
    let legs = build_payment_legs(
        10_000,
        "dev",
        "dev@example.com",
        &[(
            CommercialTerms {
                version: 1,
                operator_pubkey: "op".into(),
                payment_destination: "op@example.com".into(),
                fee: FeePolicy::Fixed { amount_msat: 1_000 },
                limitations: vec![],
            },
            "terms".into(),
        )],
    )
    .expect("legs");
    let quote = SignedQuote::new_with_policy(
        "q".into(),
        "buyer".into(),
        "listing".into(),
        "30402:dev:g".into(),
        "processor".into(),
        10_000,
        ISSUED,
        &destination,
        legs.clone(),
        policy,
    )
    .expect("quote");
    (quote, legs)
}

fn preflights(legs: &[PaymentLeg], expiries: &[u64]) -> Vec<InvoicePreflight> {
    legs.iter()
        .zip(expiries)
        .map(|(leg, expires_at)| InvoicePreflight {
            leg_id: leg.leg_id.clone(),
            recipient_pubkey: leg.recipient_pubkey.clone(),
            amount_msat: leg.amount_msat,
            payment_hash: "11".repeat(32),
            lnurl_origin: "https://example.com".into(),
            callback: "https://example.com/cb".into(),
            lsp_pubkey: "lsp".into(),
            invoice_expires_at: *expires_at,
        })
        .collect()
}

#[test]
fn short_invoices_keep_the_minimum_confirmation_window() {
    let policy = policy();
    let (mut quote, legs) = draft(&policy);
    assert_eq!(quote.payment_expires_at, ISSUED + 1_800);
    quote
        .activate_with_policy(
            ISSUED + 1,
            &preflights(&legs, &[ISSUED + 600, ISSUED + 900]),
            &policy,
        )
        .expect("activate");
    assert_eq!(quote.confirmation_expires_at, ISSUED + 86_400);
}

#[test]
fn confirmation_window_stretches_to_latest_invoice_expiry() {
    let policy = policy();
    let (mut quote, legs) = draft(&policy);
    // A wallet issuing 24h invoices a few seconds after quote issuance used to
    // fail with "invoice expiry outside quote window".
    let long = ISSUED + 3 + 86_400;
    quote
        .activate_with_policy(
            ISSUED + 3,
            &preflights(&legs, &[ISSUED + 600, long]),
            &policy,
        )
        .expect("activate");
    assert_eq!(quote.confirmation_expires_at, long);
    assert!(validate_quote_deadlines(&quote).is_ok());
}

#[test]
fn invoice_beyond_policy_maximum_is_rejected_without_extending() {
    let policy = policy();
    let (mut quote, legs) = draft(&policy);
    let original = quote.confirmation_expires_at;
    let result = quote.activate_with_policy(
        ISSUED + 1,
        &preflights(&legs, &[ISSUED + 600, ISSUED + 604_801]),
        &policy,
    );
    assert!(matches!(result, Err(SettlementError::Preflight(_))));
    assert_eq!(quote.confirmation_expires_at, original);
    assert_eq!(quote.state, QuoteState::Draft);
    // Exactly at the cap is accepted.
    quote
        .activate_with_policy(
            ISSUED + 1,
            &preflights(&legs, &[ISSUED + 600, ISSUED + 604_800]),
            &policy,
        )
        .expect("activate at cap");
    assert_eq!(quote.confirmation_expires_at, ISSUED + 604_800);
}

#[test]
fn already_expired_invoice_is_rejected() {
    let policy = policy();
    let (mut quote, legs) = draft(&policy);
    assert!(quote
        .activate_with_policy(
            ISSUED + 10,
            &preflights(&legs, &[ISSUED + 10, ISSUED + 600]),
            &policy
        )
        .is_err());
}

#[test]
fn deadline_is_fixed_after_activation() {
    let policy = policy();
    let (mut quote, legs) = draft(&policy);
    quote
        .activate_with_policy(
            ISSUED + 1,
            &preflights(&legs, &[ISSUED + 600, ISSUED + 700]),
            &policy,
        )
        .expect("activate");
    assert!(quote
        .activate_with_policy(
            ISSUED + 2,
            &preflights(&legs, &[ISSUED + 600, ISSUED + 200_000]),
            &policy
        )
        .is_err());
    assert_eq!(quote.confirmation_expires_at, ISSUED + 86_400);
}

#[test]
fn custom_policy_drives_deadlines() {
    let policy = QuoteDeadlinePolicy {
        payment_window_secs: 600,
        min_confirmation_window_secs: 3_600,
        max_confirmation_window_secs: 7_200,
    };
    let (mut quote, legs) = draft(&policy);
    assert_eq!(quote.payment_expires_at, ISSUED + 600);
    assert_eq!(quote.confirmation_expires_at, ISSUED + 3_600);
    assert!(quote
        .activate_with_policy(
            ISSUED + 1,
            &preflights(&legs, &[ISSUED + 600, ISSUED + 7_201]),
            &policy
        )
        .is_err());
    quote
        .activate_with_policy(
            ISSUED + 1,
            &preflights(&legs, &[ISSUED + 600, ISSUED + 5_000]),
            &policy,
        )
        .expect("activate");
    assert_eq!(quote.confirmation_expires_at, ISSUED + 5_000);
}

#[test]
fn policy_validation_rejects_incoherent_windows() {
    assert!(QuoteDeadlinePolicy::default().validate().is_ok());
    let base = policy();
    for bad in [
        QuoteDeadlinePolicy {
            payment_window_secs: 0,
            ..base
        },
        QuoteDeadlinePolicy {
            payment_window_secs: 90_000,
            ..base
        },
        QuoteDeadlinePolicy {
            min_confirmation_window_secs: 700_000,
            ..base
        },
        QuoteDeadlinePolicy {
            max_confirmation_window_secs: PROTOCOL_MAX_CONFIRMATION_WINDOW_SECS + 1,
            ..base
        },
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
}

#[test]
fn structural_deadline_check_rejects_malformed_quotes() {
    let policy = policy();
    let (quote, _) = draft(&policy);
    assert!(validate_quote_deadlines(&quote).is_ok());
    let cases = [
        SignedQuote {
            payment_expires_at: ISSUED,
            ..quote.clone()
        },
        SignedQuote {
            confirmation_expires_at: quote.payment_expires_at - 1,
            ..quote.clone()
        },
        SignedQuote {
            confirmation_expires_at: ISSUED + PROTOCOL_MAX_CONFIRMATION_WINDOW_SECS + 1,
            ..quote.clone()
        },
        SignedQuote {
            issued_at: u64::MAX,
            ..quote.clone()
        },
    ];
    for bad in cases {
        assert!(validate_quote_deadlines(&bad).is_err(), "{bad:?}");
    }
    let at_ceiling = SignedQuote {
        confirmation_expires_at: ISSUED + PROTOCOL_MAX_CONFIRMATION_WINDOW_SECS,
        ..quote
    };
    assert!(validate_quote_deadlines(&at_ceiling).is_ok());
}
