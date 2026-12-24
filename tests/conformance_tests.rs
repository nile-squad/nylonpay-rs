//! Conformance vectors V1-V7 from the Nylon Pay SDK Spec (Security §Conformance vectors, S19).

use nylonpay::{create_canonical_payload, create_signature};
use serde_json::Value;

const SECRET: &str = "nps_test_conformance_secret";
const FINGERPRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const NONCE: &str = "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6";
const TIMESTAMP: &str = "1718976000000";

#[test]
fn conformance_vectors_v1_through_v7() {
    let vectors = [
        (
            "V1",
            r#"{"amount":5000,"currency":"UGX","customer":{"name":"John Doe","phoneNumber":"+256700000000"},"description":"Test payment","reference":"ORDER-2026-001","metadata":{"orderId":"12345","items":"3"}}"#,
            r#"{"amount":5000,"currency":"UGX","customer":{"name":"John Doe","phoneNumber":"+256700000000"},"description":"Test payment","metadata":{"items":"3","orderId":"12345"},"reference":"ORDER-2026-001"}"#,
            "dc6e1717d7c37d7a3b334087d9882c07663edb2dfc8f2f06cd77c0d2d8a58686",
        ),
        (
            "V2",
            r#"{"metadata":{"items":"3","orderId":"12345"},"reference":"ORDER-2026-001","description":"Test payment","customer":{"phoneNumber":"+256700000000","name":"John Doe"},"currency":"UGX","amount":5000}"#,
            r#"{"amount":5000,"currency":"UGX","customer":{"name":"John Doe","phoneNumber":"+256700000000"},"description":"Test payment","metadata":{"items":"3","orderId":"12345"},"reference":"ORDER-2026-001"}"#,
            "dc6e1717d7c37d7a3b334087d9882c07663edb2dfc8f2f06cd77c0d2d8a58686",
        ),
        (
            "V3",
            r#"{"items":[{"unitPrice":2000,"name":"Zeta","quantity":1},{"name":"Alpha","quantity":2,"unitPrice":500}],"tags":["b","a","c"],"amount":4500}"#,
            r#"{"amount":4500,"items":[{"name":"Zeta","quantity":1,"unitPrice":2000},{"name":"Alpha","quantity":2,"unitPrice":500}],"tags":["b","a","c"]}"#,
            "98478585cf5ce0193a9aa6a6e86ff7f5dfc025945d03547dd548b9356b797e4b",
        ),
        (
            "V4",
            r#"{"note":"café / 50% <b>&\"quoted\"</b>","path":"a/b/c","backslash":"x\\y","newline":"line1\nline2\ttab"}"#,
            r#"{"backslash":"x\\y","newline":"line1\nline2\ttab","note":"café / 50% <b>&\"quoted\"</b>","path":"a/b/c"}"#,
            "80eb3c6e35b8b3dcc67a57e056634b6f68f2f84b9454bea3aa5e86647eb47649",
        ),
        (
            "V5",
            r#"{"Z":1,"_x":2,"a":3,"A":4,"z":5,"0":6}"#,
            r#"{"0":6,"A":4,"Z":1,"_x":2,"a":3,"z":5}"#,
            "7b9da2fccf0140a7b721715b7b61f17ad3407bd40659b54d983c8e8379108adc",
        ),
        (
            "V6",
            r#"{"emptyObject":{},"emptyArray":[],"emptyString":"","zero":0}"#,
            r#"{"emptyArray":[],"emptyObject":{},"emptyString":"","zero":0}"#,
            "f1d8a628663cc9279c675b001e5142e10c6880c2713145f7ebb946c73af2e875",
        ),
        (
            "V7",
            r#"{"ÿ":1,"Ā":2,"a":3,"注文":4}"#,
            r#"{"a":3,"ÿ":1,"Ā":2,"注文":4}"#,
            "f43182515649622666b920ac1274d6be5ee395d7c295a4eab6e914a48b212a3a",
        ),
    ];

    for (id, raw_json, expected_canonical, expected_sig) in vectors {
        let value: Value = serde_json::from_str(raw_json).expect("valid vector JSON");
        let canonical = create_canonical_payload(&value);
        assert_eq!(canonical, expected_canonical, "{id} canonical mismatch");

        let sig = create_signature(FINGERPRINT, NONCE, TIMESTAMP, &value, SECRET);
        assert_eq!(sig, expected_sig, "{id} signature mismatch");
    }
}
