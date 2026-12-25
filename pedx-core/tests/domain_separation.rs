//! Domain separation and unambiguous encoding of every PRF, KDF and SHA-256
//! input of the protocol (SPEC.md, release v0.3.2).
//!
//! `FORMATS` states, for every derivation, the function and its key, the
//! label and the fixed-width fields. The tests check that
//!
//! * every label is length-prefixed, so no tag is a prefix of another;
//! * two formats of one function (SHA-256, or HKDF-Expand under one key) can
//!   never produce the same input: their labels differ, or their lengths do;
//! * every subkey is used with exactly one label and one output length;
//! * both anchors end in their 32-byte salt (public zero at Init);
//! * example derivations match the corresponding protocol vectors.

use std::collections::HashMap;

use curve25519_dalek::scalar::Scalar;
use hkdf::Hkdf;
use pedx_core::{points, sha256};
use sha2::Sha512;
use solana_zk_sdk::encryption::pedersen::{Pedersen, PedersenOpening};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Function {
    /// SHA-256.
    Sha256,
    /// HKDF-Expand-SHA512 under the named 64-byte key.
    Expand(&'static str),
    /// HKDF-SHA512 with the salt `pedx1/chan` and the KEM shared secret.
    Channel,
}

struct Format {
    name: &'static str,
    function: Function,
    label: Option<&'static str>,
    fields: &'static [(&'static str, usize)],
    output: usize,
}

impl Format {
    fn input_len(&self) -> usize {
        let tag = self.label.map_or(0, |label| label.len() + 1);
        tag + self.fields.iter().map(|(_, width)| width).sum::<usize>()
    }
}

/// Every derivation of SPEC.md: Keys, Credit, Owner balance record,
/// Range-proof prover and Hash log.
const FORMATS: &[Format] = &[
    // SHA-256 without a tag: the three plain digests.
    Format {
        name: "ek_hash",
        function: Function::Sha256,
        label: None,
        fields: &[("ek", 1216)],
        output: 32,
    },
    Format {
        name: "ct_hash",
        function: Function::Sha256,
        label: None,
        fields: &[("ct", 1120)],
        output: 32,
    },
    Format {
        // The program keeps the first 8 bytes of the digest.
        name: "incarnation",
        function: Function::Sha256,
        label: None,
        fields: &[("account", 32), ("slot", 8)],
        output: 32,
    },
    // SHA-256 with a tag: client derivations.
    Format {
        name: "credit_anchor",
        function: Function::Sha256,
        label: Some("pedx1/credit-anchor"),
        fields: &[("dst", 32), ("C", 32), ("x", 8), ("r", 32), ("s_c", 32)],
        output: 32,
    },
    Format {
        name: "owner_anchor",
        function: Function::Sha256,
        label: Some("pedx1/anchor"),
        fields: &[
            ("mint", 32),
            ("account", 32),
            ("incarnation", 8),
            ("seq", 8),
            ("b", 8),
            ("r_b", 32),
            ("salt", 32),
        ],
        output: 32,
    },
    // SHA-256 with a tag: the hash log.
    Format {
        name: "pend_genesis",
        function: Function::Sha256,
        label: Some("pedx1/pend-genesis"),
        fields: &[("account", 32), ("incarnation", 8), ("bucket_seq", 8)],
        output: 32,
    },
    Format {
        name: "park_genesis",
        function: Function::Sha256,
        label: Some("pedx1/park-genesis"),
        fields: &[("account", 32), ("incarnation", 8), ("bucket_seq", 8)],
        output: 32,
    },
    Format {
        name: "overflow_genesis",
        function: Function::Sha256,
        label: Some("pedx1/overflow-genesis"),
        fields: &[("account", 32), ("incarnation", 8), ("bucket_seq", 8)],
        output: 32,
    },
    Format {
        name: "overflow_append",
        function: Function::Sha256,
        label: Some("pedx1/overflow"),
        fields: &[("digest", 32), ("C", 32), ("meta", 32)],
        output: 32,
    },
    Format {
        name: "pend_append",
        function: Function::Sha256,
        label: Some("pedx1/pend"),
        fields: &[("digest", 32), ("C", 32), ("meta", 32)],
        output: 32,
    },
    Format {
        name: "park_append",
        function: Function::Sha256,
        label: Some("pedx1/park"),
        fields: &[("digest", 32), ("C", 32), ("meta", 32)],
        output: 32,
    },
    Format {
        name: "meta",
        function: Function::Sha256,
        label: Some("pedx1/meta"),
        fields: &[("kind", 1), ("src", 32), ("src_inc", 8), ("rest", 32)],
        output: 32,
    },
    Format {
        name: "rest_deposit",
        function: Function::Sha256,
        label: Some("pedx1/deposit"),
        fields: &[("d", 8)],
        output: 32,
    },
    Format {
        name: "transfer_body",
        function: Function::Sha256,
        label: Some("pedx1/transfer-body"),
        fields: &[("ek_version", 4), ("ct", 1120), ("enc", 40), ("nonce", 16)],
        output: 32,
    },
    Format {
        name: "rest_transfer",
        function: Function::Sha256,
        label: Some("pedx1/transfer"),
        fields: &[("body", 32), ("a", 32)],
        output: 32,
    },
    // HKDF-Expand under PRK: the five subkeys and the KEM seed.
    Format {
        name: "k_es",
        function: Function::Expand("PRK"),
        label: Some("pedx1/eseed"),
        fields: &[],
        output: 64,
    },
    Format {
        name: "k_r",
        function: Function::Expand("PRK"),
        label: Some("pedx1/rhedge"),
        fields: &[],
        output: 64,
    },
    Format {
        name: "k_ae",
        function: Function::Expand("PRK"),
        label: Some("pedx1/ae"),
        fields: &[],
        output: 64,
    },
    Format {
        name: "k_salt",
        function: Function::Expand("PRK"),
        label: Some("pedx1/anchor-salt"),
        fields: &[],
        output: 64,
    },
    Format {
        name: "k_pr",
        function: Function::Expand("PRK"),
        label: Some("pedx1/prover"),
        fields: &[],
        output: 64,
    },
    Format {
        name: "seed_X",
        function: Function::Expand("PRK"),
        label: Some("pedx1/xwing"),
        fields: &[("ek_version", 4)],
        output: 32,
    },
    // HKDF-Expand under the subkeys.
    Format {
        name: "r_mask",
        function: Function::Expand("k_r"),
        label: Some("pedx1/r"),
        fields: &[
            ("mint", 32),
            ("src", 32),
            ("out_counter", 8),
            ("dst", 32),
            ("x", 8),
            ("nonce", 16),
            ("rho", 64),
            ("rho_pr", 64),
        ],
        output: 64,
    },
    Format {
        name: "eseed",
        function: Function::Expand("k_es"),
        label: Some("pedx1/eseed"),
        fields: &[
            ("nonce", 16),
            ("mint", 32),
            ("src", 32),
            ("dst", 32),
            ("x", 8),
            ("r", 32),
            ("ek_hash", 32),
            ("ek_version", 4),
        ],
        output: 64,
    },
    Format {
        name: "owner_mask",
        function: Function::Expand("k_ae"),
        label: Some("pedx1/ae"),
        fields: &[
            ("mint", 32),
            ("account", 32),
            ("incarnation", 8),
            ("seq", 8),
            ("C_new", 32),
        ],
        output: 40,
    },
    Format {
        name: "salt",
        function: Function::Expand("k_salt"),
        label: Some("pedx1/anchor-salt"),
        fields: &[
            ("mint", 32),
            ("account", 32),
            ("incarnation", 8),
            ("seq", 8),
        ],
        output: 32,
    },
    Format {
        name: "prover_scalar",
        function: Function::Expand("k_pr"),
        label: Some("pedx1/prover-scalar"),
        fields: &[
            ("context", 264),
            ("v_1", 8),
            ("gamma_1", 32),
            ("rho_pr", 64),
            ("index", 4),
        ],
        output: 64,
    },
    // The channel key: HKDF-SHA512 under the shared secret, no label.
    Format {
        name: "channel_key",
        function: Function::Channel,
        label: None,
        fields: &[
            ("mint", 32),
            ("src", 32),
            ("dst", 32),
            ("C", 32),
            ("ek_version", 4),
            ("nonce", 16),
            ("ek_hash", 32),
            ("ct_hash", 32),
        ],
        output: 72,
    },
];

/// `tag(s) = u8(len(s)) ‖ ASCII(s)`, written from SPEC.md.
fn tagged(label: &str) -> Vec<u8> {
    let length = u8::try_from(label.len()).expect("label shorter than 256 bytes");
    let mut bytes = vec![length];
    bytes.extend_from_slice(label.as_bytes());
    bytes
}

fn format_of(name: &str) -> &'static Format {
    FORMATS
        .iter()
        .find(|format| format.name == name)
        .unwrap_or_else(|| panic!("no format {name}"))
}

/// Two formats of one function have disjoint sets of inputs.
fn disjoint(a: &Format, b: &Format) -> bool {
    match (a.label, b.label) {
        // A tag starts with the length of its label, so two different labels
        // make the inputs differ within the shorter tag.
        (Some(x), Some(y)) if x != y => true,
        // Otherwise every field has a fixed width, and the inputs can only
        // coincide if their lengths do.
        _ => a.input_len() != b.input_len(),
    }
}

#[test]
fn tags_are_prefix_free() {
    for a in FORMATS.iter().filter_map(|format| format.label) {
        for b in FORMATS.iter().filter_map(|format| format.label) {
            if a != b {
                assert!(
                    !tagged(b).starts_with(&tagged(a)),
                    "the tag of {a} is a prefix of the tag of {b}"
                );
            }
        }
    }
}

#[test]
fn inputs_of_one_function_are_disjoint() {
    for (i, a) in FORMATS.iter().enumerate() {
        for b in &FORMATS[i + 1..] {
            if a.function == b.function {
                assert!(
                    disjoint(a, b),
                    "{} and {} can produce the same input",
                    a.name,
                    b.name
                );
            }
        }
    }
}

#[test]
fn every_subkey_has_one_label_and_one_length() {
    for key in ["k_r", "k_es", "k_ae", "k_salt", "k_pr"] {
        let uses = FORMATS
            .iter()
            .filter(|format| format.function == Function::Expand(key))
            .count();
        assert_eq!(uses, 1, "{key}");
    }
    let root = FORMATS
        .iter()
        .filter(|format| format.function == Function::Expand("PRK"))
        .count();
    assert_eq!(root, 6, "PRK derives five subkeys and the KEM seed");
    let channel = FORMATS
        .iter()
        .filter(|format| format.function == Function::Channel)
        .count();
    assert_eq!(channel, 1);
}

#[test]
fn plain_digests_and_anchors() {
    let mut untagged: Vec<_> = FORMATS
        .iter()
        .filter(|format| format.function == Function::Sha256 && format.label.is_none())
        .map(|format| format.name)
        .collect();
    untagged.sort_unstable();
    assert_eq!(untagged, ["ct_hash", "ek_hash", "incarnation"]);
    for name in ["credit_anchor", "owner_anchor"] {
        let last = format_of(name).fields.last().expect("fields");
        assert_eq!(last.1, 32, "{name} must end in its 32-byte salt");
    }
}

#[test]
fn prover_input_length_determines_the_number_of_openings() {
    let format = format_of("prover_scalar");
    let tag = tagged("pedx1/prover-scalar").len();
    let fixed = tag + 264 + 64 + 4;
    assert_eq!(format_of("r_mask").input_len(), 264);
    assert_eq!(format_of("eseed").input_len(), 200);
    assert_eq!(format.input_len(), fixed + 40);
    let untagged: Vec<usize> = FORMATS
        .iter()
        .filter(|format| format.function == Function::Sha256 && format.label.is_none())
        .map(Format::input_len)
        .collect();
    // A batched context holds at most eight commitments.
    for m in 1..=8usize {
        let mut fields = format.fields[..1].to_vec();
        for _ in 0..m {
            fields.extend_from_slice(&format.fields[1..3]);
        }
        fields.extend_from_slice(&format.fields[3..]);
        let length = tag + fields.iter().map(|(_, width)| width).sum::<usize>();
        assert_eq!(length, fixed + 40 * m);
        assert_eq!((length - fixed) / 40, m);
        assert!(!untagged.contains(&length), "{m} openings");
    }
}

struct Vectors(HashMap<&'static str, Vec<u8>>);

impl Vectors {
    fn load() -> Self {
        let vectors = include_str!("../vectors/pedx-protocol.txt")
            .lines()
            .map(|line| {
                let (name, value) = line.split_once(' ').expect("name and value");
                (name, hex::decode(value).expect("hex value"))
            })
            .collect();
        Self(vectors)
    }

    fn get(&self, name: &str) -> &[u8] {
        self.0
            .get(name)
            .unwrap_or_else(|| panic!("no vector {name}"))
    }
}

/// The input of a derivation, built from the table: the tag, then every
/// field at its declared width.
fn encode(name: &str, fields: &[&[u8]]) -> Vec<u8> {
    let format = format_of(name);
    assert_eq!(
        fields.len(),
        format.fields.len(),
        "{name}: number of fields"
    );
    let mut input = format.label.map(tagged).unwrap_or_default();
    for ((field, width), value) in format.fields.iter().zip(fields) {
        assert_eq!(value.len(), *width, "{name}: width of {field}");
        input.extend_from_slice(value);
    }
    input
}

fn sha(name: &str, fields: &[&[u8]]) -> Vec<u8> {
    assert_eq!(format_of(name).function, Function::Sha256, "{name}");
    sha256(&[encode(name, fields).as_slice()]).to_vec()
}

fn prf(name: &str, key: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let format = format_of(name);
    assert!(matches!(format.function, Function::Expand(_)), "{name}");
    expand(key, &encode(name, fields), format.output)
}

fn channel(ss: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let format = format_of("channel_key");
    assert_eq!(format.function, Function::Channel);
    let prk = extract(b"pedx1/chan", ss);
    expand(&prk, &encode("channel_key", fields), format.output)
}

fn extract(salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    let (prk, _) = Hkdf::<Sha512>::extract(Some(salt), ikm);
    prk.to_vec()
}

fn expand(key: &[u8], info: &[u8], length: usize) -> Vec<u8> {
    let kdf = Hkdf::<Sha512>::from_prk(key).expect("64-byte key");
    let mut output = vec![0; length];
    kdf.expand(info, &mut output).expect("output length");
    output
}

fn reduce(wide: &[u8]) -> Vec<u8> {
    let wide: [u8; 64] = wide.try_into().expect("64 bytes");
    Scalar::from_bytes_mod_order_wide(&wide).to_bytes().to_vec()
}

fn xor(left: &[u8], right: &[u8]) -> Vec<u8> {
    assert_eq!(left.len(), right.len());
    left.iter().zip(right).map(|(a, b)| a ^ b).collect()
}

fn meta(kind: u8, source: &[u8], incarnation: &[u8], rest: &[u8]) -> Vec<u8> {
    sha("meta", &[&[kind], source, incarnation, rest])
}

/// The inputs are those of `vectors/README.md`.
#[test]
fn table_reproduces_the_protocol_vectors() {
    let v = Vectors::load();
    let ikm: Vec<u8> = (0..64).collect();
    let mint = [0x11u8; 32];
    let src = [0x22u8; 32];
    let dst = [0x33u8; 32];
    let version = 7u32.to_le_bytes();
    let rho = [0x44u8; 64];
    let nonce = [0x55u8; 16];
    let transfer_entropy = [0x66u8; 64];
    let amount = 67u64.to_le_bytes();
    let counter = 5u64.to_le_bytes();
    let incarnation = 0x1020_3040_5060_7080u64.to_le_bytes();

    // Keys.
    let prk = extract(b"pedx1/root", &ikm);
    assert_eq!(prk, v.get("prk"));
    for name in ["k_es", "k_r", "k_ae", "k_salt", "k_pr"] {
        assert_eq!(prf(name, &prk, &[]), v.get(name), "{name}");
    }
    assert_eq!(prf("seed_X", &prk, &[&version]), v.get("seed_X"));
    let ek_hash = sha("ek_hash", &[v.get("ek")]);
    assert_eq!(ek_hash, v.get("ek_hash"));

    // Credit.
    let mask = prf(
        "r_mask",
        v.get("k_r"),
        &[
            &mint,
            &src,
            &counter,
            &dst,
            &amount,
            &nonce,
            &rho,
            &transfer_entropy,
        ],
    );
    assert_eq!(mask, v.get("r_mask"));
    let r = reduce(&xor(&rho, &mask));
    assert_eq!(r, v.get("r"));
    let eseed = prf(
        "eseed",
        v.get("k_es"),
        &[
            &nonce,
            &mint,
            &src,
            &dst,
            &amount,
            r.as_slice(),
            ek_hash.as_slice(),
            &version,
        ],
    );
    assert_eq!(eseed, v.get("eseed"));
    let ct_hash = sha("ct_hash", &[v.get("ct")]);
    let key = channel(
        v.get("ss"),
        &[
            &mint,
            &src,
            &dst,
            v.get("C"),
            &version,
            &nonce,
            ek_hash.as_slice(),
            ct_hash.as_slice(),
        ],
    );
    assert_eq!(key, v.get("K"));
    let opening = [amount.as_slice(), r.as_slice()].concat();
    assert_eq!(xor(&opening, &key[..40]), v.get("enc"));
    let credit_anchor = sha(
        "credit_anchor",
        &[&dst, v.get("C"), &amount, r.as_slice(), &key[40..]],
    );
    assert_eq!(credit_anchor, v.get("credit_anchor"));

    // Hash log: a Deposit of 13, the Transfer and its Return.
    let rest_deposit = sha("rest_deposit", &[&13u64.to_le_bytes()]);
    assert_eq!(rest_deposit, v.get("rest_deposit"));
    let body = sha(
        "transfer_body",
        &[&version, v.get("ct"), v.get("enc"), &nonce],
    );
    let rest_transfer = sha("rest_transfer", &[body.as_slice(), v.get("credit_anchor")]);
    assert_eq!(rest_transfer, v.get("rest_transfer"));
    let meta_deposit = meta(1, &dst, &incarnation, &rest_deposit);
    let meta_transfer = meta(2, &src, &incarnation, &rest_transfer);
    let meta_return = meta(3, &dst, &incarnation, &meta_transfer);
    assert_eq!(meta_deposit, v.get("meta_deposit"));
    assert_eq!(meta_transfer, v.get("meta_transfer"));
    assert_eq!(meta_return, v.get("meta_return"));
    let genesis = sha("pend_genesis", &[&dst, &incarnation, &42u64.to_le_bytes()]);
    assert_eq!(genesis, v.get("genesis"));
    let deposit = points::public_commitment(13).expect("13 G");
    let append_1 = sha(
        "pend_append",
        &[genesis.as_slice(), &deposit, meta_deposit.as_slice()],
    );
    let append_2 = sha(
        "pend_append",
        &[append_1.as_slice(), v.get("C"), meta_transfer.as_slice()],
    );
    let append_3 = sha(
        "pend_append",
        &[append_2.as_slice(), v.get("C"), meta_return.as_slice()],
    );
    assert_eq!(append_1, v.get("append_1"));
    assert_eq!(append_2, v.get("append_2"));
    assert_eq!(append_3, v.get("append_3"));
    let park_genesis = sha("park_genesis", &[&dst, &incarnation, &0u64.to_le_bytes()]);
    assert_eq!(park_genesis, v.get("park_genesis"));
    let park_append = sha(
        "park_append",
        &[park_genesis.as_slice(), v.get("C"), meta_return.as_slice()],
    );
    assert_eq!(park_append, v.get("park_append"));
    let overflow_genesis = sha(
        "overflow_genesis",
        &[&src, &incarnation, &0u64.to_le_bytes()],
    );
    assert_eq!(overflow_genesis, v.get("overflow_genesis"));
    let overflow_append = sha(
        "overflow_append",
        &[
            overflow_genesis.as_slice(),
            v.get("C"),
            meta_return.as_slice(),
        ],
    );
    assert_eq!(overflow_append, v.get("overflow_append"));

    let initial = sha(
        "owner_anchor",
        &[
            &mint,
            &dst,
            &incarnation,
            &[0; 8],
            &[0; 8],
            &[0; 32],
            &[0; 32],
        ],
    );
    assert_eq!(initial, v.get("A0"));
    // Owner record of `dst` for the credit's own opening, expected_seq = 8.
    let seq = 9u64.to_le_bytes();
    let owner_pad = prf(
        "owner_mask",
        v.get("k_ae"),
        &[&mint, &dst, &incarnation, &seq, v.get("C")],
    );
    assert_eq!(owner_pad, v.get("owner_pad"));
    assert_eq!(xor(&opening, &owner_pad), v.get("ae"));
    let salt = prf("salt", v.get("k_salt"), &[&mint, &dst, &incarnation, &seq]);
    assert_eq!(salt, v.get("salt"));
    let anchor = sha(
        "owner_anchor",
        &[
            &mint,
            &dst,
            &incarnation,
            &seq,
            &amount,
            r.as_slice(),
            salt.as_slice(),
        ],
    );
    assert_eq!(anchor, v.get("A"));

    // Prover: one U64 range for 42 G + 7 H, rho_pr = 64 bytes of 0x63. The
    // context is eight commitment slots followed by eight bit lengths.
    let commitment = Pedersen::with(42u64, &PedersenOpening::new(Scalar::from(7u64))).to_bytes();
    let mut context = [0u8; 264];
    context[..32].copy_from_slice(&commitment);
    context[256] = 64;
    let rho_pr = [0x63u8; 64];
    for (index, name) in [(0u32, "s_0"), (1, "s_1"), (131, "s_131")] {
        let wide = prf(
            "prover_scalar",
            v.get("k_pr"),
            &[
                &context,
                &42u64.to_le_bytes(),
                Scalar::from(7u64).as_bytes(),
                &rho_pr,
                &index.to_le_bytes(),
            ],
        );
        assert_eq!(reduce(&wide), v.get(name), "{name}");
    }
}
