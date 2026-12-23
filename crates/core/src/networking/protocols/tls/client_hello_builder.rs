use crate::crypto::digest::{HashAlgorithm, digest};
use crate::crypto::ec;
use crate::models::TlsFingerprint;

const GREASE_TABLE: [u16; 16] = [
    0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A, 0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A, 0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
    0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
];

const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

const GREASE_KEY_SHARE: &[u8] = &[0x00];

pub const QUIC_SIGNATURE_ALGORITHMS: [u16; 10] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0203, 0x0201,
];

fn grease(seed: u8) -> u16 {
    GREASE_TABLE[usize::from(seed) % GREASE_TABLE.len()]
}

fn is_grease(value: u16) -> bool {
    value & 0x0F0F == 0x0A0A
}

struct GreaseValues {
    cipher: u16,
    first_extension: u16,
    group: u16,
    signature_algorithm: u16,
    version: u16,
    last_extension: u16,
}

impl GreaseValues {
    fn derive(random: &[u8; 32]) -> Self {
        let cipher = grease(random[24]);
        let first_extension = grease(random[25]);
        let group = grease(random[26]);
        let signature_algorithm = grease(random[27]);
        let version = grease(random[28]);
        let mut last_extension = grease(random[29]);
        if last_extension == first_extension {
            last_extension = grease(random[29].wrapping_add(1));
        }
        Self {
            cipher,
            first_extension,
            group,
            signature_algorithm,
            version,
            last_extension,
        }
    }
}

fn push_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn derive_pseudo_random_bytes(random: &[u8], label: &str, length: usize) -> Vec<u8> {
    let mut result = Vec::with_capacity(length);
    let mut counter: u8 = 0;
    while result.len() < length {
        let hash = digest(
            HashAlgorithm::Sha256,
            &[random, label.as_bytes(), &[counter]],
        );
        let to_copy = hash.len().min(length - result.len());
        result.extend_from_slice(&hash[..to_copy]);
        counter = counter.wrapping_add(1);
    }
    result
}

fn extension(extension_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(4 + payload.len());
    push_u16(&mut result, extension_type);
    push_u16(&mut result, payload.len() as u16);
    result.extend_from_slice(payload);
    result
}

fn empty_extension(extension_type: u16) -> Vec<u8> {
    extension(extension_type, &[])
}

fn u16_list_extension(extension_type: u16, values: &[u16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(2 + values.len() * 2);
    push_u16(&mut payload, (values.len() * 2) as u16);
    for value in values {
        push_u16(&mut payload, *value);
    }
    extension(extension_type, &payload)
}

fn short_u16_list_extension(extension_type: u16, values: &[u16]) -> Vec<u8> {
    let mut payload = Vec::with_capacity(1 + values.len() * 2);
    payload.push((values.len() * 2) as u8);
    for value in values {
        push_u16(&mut payload, *value);
    }
    extension(extension_type, &payload)
}

fn protocol_list_extension<S: AsRef<str>>(extension_type: u16, protocols: &[S]) -> Vec<u8> {
    let mut list = Vec::new();
    for protocol in protocols {
        let bytes = protocol.as_ref().as_bytes();
        if bytes.is_empty() {
            continue;
        }
        list.push(bytes.len() as u8);
        list.extend_from_slice(bytes);
    }
    let mut payload = Vec::with_capacity(2 + list.len());
    push_u16(&mut payload, list.len() as u16);
    payload.extend_from_slice(&list);
    extension(extension_type, &payload)
}

pub fn build_sni_extension(server_name: &str) -> Vec<u8> {
    let name_bytes = server_name.as_bytes();
    let mut payload = Vec::with_capacity(5 + name_bytes.len());
    let list_len = name_bytes.len() + 3;
    push_u16(&mut payload, list_len as u16);
    payload.push(0x00);
    push_u16(&mut payload, name_bytes.len() as u16);
    payload.extend_from_slice(name_bytes);
    extension(0x0000, &payload)
}

fn status_request_ext() -> Vec<u8> {
    extension(0x0005, &[0x01, 0x00, 0x00, 0x00, 0x00])
}

fn supported_groups_ext(groups: &[u16]) -> Vec<u8> {
    u16_list_extension(0x000A, groups)
}

fn ec_point_formats_ext() -> Vec<u8> {
    extension(0x000B, &[0x01, 0x00])
}

fn signature_algorithms_ext(algorithms: &[u16]) -> Vec<u8> {
    u16_list_extension(0x000D, algorithms)
}

fn alpn_ext<S: AsRef<str>>(protocols: &[S]) -> Vec<u8> {
    protocol_list_extension(0x0010, protocols)
}

fn alpn_or_default_ext(alpn: Option<&[String]>) -> Vec<u8> {
    match alpn {
        Some(protocols) => alpn_ext(protocols),
        None => alpn_ext(&DEFAULT_ALPN),
    }
}

fn sct_ext() -> Vec<u8> {
    empty_extension(0x0012)
}

fn padding_ext(length: usize) -> Vec<u8> {
    extension(0x0015, &vec![0u8; length])
}

fn extended_master_secret_ext() -> Vec<u8> {
    empty_extension(0x0017)
}

fn compress_cert_ext(algorithms: &[u16]) -> Vec<u8> {
    short_u16_list_extension(0x001B, algorithms)
}

fn record_size_limit_ext(limit: u16) -> Vec<u8> {
    extension(0x001C, &limit.to_be_bytes())
}

fn delegated_credentials_ext(algorithms: &[u16]) -> Vec<u8> {
    u16_list_extension(0x0022, algorithms)
}

fn session_ticket_ext() -> Vec<u8> {
    empty_extension(0x0023)
}

fn supported_versions_ext(versions: &[u16]) -> Vec<u8> {
    short_u16_list_extension(0x002B, versions)
}

fn psk_key_exchange_modes_ext() -> Vec<u8> {
    extension(0x002D, &[0x01, 0x01])
}

fn key_share_ext(entries: &[(u16, &[u8])]) -> Vec<u8> {
    let mut list = Vec::new();
    for (group, key_data) in entries {
        push_u16(&mut list, *group);
        push_u16(&mut list, key_data.len() as u16);
        list.extend_from_slice(key_data);
    }
    let mut payload = Vec::with_capacity(2 + list.len());
    push_u16(&mut payload, list.len() as u16);
    payload.extend_from_slice(&list);
    extension(0x0033, &payload)
}

fn application_settings_ext(protocols: &[&str]) -> Vec<u8> {
    protocol_list_extension(0x4469, protocols)
}

fn application_settings_new_ext(protocols: &[&str]) -> Vec<u8> {
    protocol_list_extension(0x44CD, protocols)
}

fn grease_ech_ext(random: &[u8], kdf_id: u16, aead_id: u16, payload_len: usize) -> Vec<u8> {
    let enc = derive_pseudo_random_bytes(random, "ech-enc", 32);
    let payload = derive_pseudo_random_bytes(random, "ech-payload", payload_len);
    let config_id = derive_pseudo_random_bytes(random, "ech-config", 1)[0];

    let mut data = Vec::with_capacity(10 + enc.len() + payload.len());
    data.push(0x00);
    push_u16(&mut data, kdf_id);
    push_u16(&mut data, aead_id);
    data.push(config_id);
    push_u16(&mut data, enc.len() as u16);
    data.extend_from_slice(&enc);
    push_u16(&mut data, payload.len() as u16);
    data.extend_from_slice(&payload);
    extension(0xFE0D, &data)
}

fn npn_ext() -> Vec<u8> {
    empty_extension(0x3374)
}

fn fake_channel_id_old_ext() -> Vec<u8> {
    empty_extension(0x754F)
}

fn renegotiation_info_ext() -> Vec<u8> {
    extension(0xFF01, &[0x00])
}

fn trust_anchors_ext(ids: &[&[u8]]) -> Vec<u8> {
    let mut list = Vec::new();
    for id in ids {
        list.push(id.len() as u8);
        list.extend_from_slice(id);
    }
    let mut payload = Vec::with_capacity(2 + list.len());
    push_u16(&mut payload, list.len() as u16);
    payload.extend_from_slice(&list);
    extension(0xCA34, &payload)
}

fn grease_ext(value: u16) -> Vec<u8> {
    empty_extension(value)
}

fn trailing_grease_ext(value: u16) -> Vec<u8> {
    extension(value, &[0x00])
}

fn mlkem768_hybrid_key_share(mlkem_encapsulation_key: &[u8], x25519_public_key: &[u8]) -> Vec<u8> {
    [mlkem_encapsulation_key, x25519_public_key].concat()
}

fn cipher_suites_data(suites: &[u16]) -> Vec<u8> {
    let mut data = Vec::with_capacity(suites.len() * 2);
    for suite in suites {
        push_u16(&mut data, *suite);
    }
    data
}

fn boring_padding_data_length(client_hello_len: usize) -> Option<usize> {
    let unpadded_len = client_hello_len;
    if unpadded_len <= 0xFF || unpadded_len >= 0x200 {
        return None;
    }
    let needed = 0x200 - unpadded_len;
    needed.checked_sub(4)
}

fn shuffle_chrome_extensions(extensions: &mut [Vec<u8>], random: &[u8; 32]) {
    let shuffleable: Vec<usize> = (0..extensions.len())
        .filter(|&index| {
            let extension = &extensions[index];
            if extension.len() < 2 {
                return true;
            }
            let extension_type = u16::from_be_bytes([extension[0], extension[1]]);
            !(is_grease(extension_type) || extension_type == 0x0015)
        })
        .collect();
    if shuffleable.len() <= 1 {
        return;
    }

    let mut seed: u64 = 0;
    for index in 0..8 {
        seed |= u64::from(random[24 + index]) << (index * 8);
    }

    for i in (1..shuffleable.len()).rev() {
        seed = seed
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let j = ((seed >> 33) % (i as u64 + 1)) as usize;
        if i != j {
            extensions.swap(shuffleable[i], shuffleable[j]);
        }
    }
}

fn derive_p256_public_key(random: &[u8]) -> [u8; ec::P256_PUBLIC_KEY_LEN] {
    let scalar = digest(HashAlgorithm::Sha256, &[random, b"p256-fingerprint"]);
    ec::p256_public_key_from_scalar(&scalar).unwrap_or([0u8; ec::P256_PUBLIC_KEY_LEN])
}

#[allow(clippy::too_many_arguments)]
pub fn build_raw_client_hello(
    fingerprint: TlsFingerprint,
    random: &[u8; 32],
    session_id: &[u8],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    omit_pq_key_shares: bool,
    mlkem_encapsulation_key: Option<&[u8]>,
) -> Vec<u8> {
    let resolved = resolve_fingerprint(fingerprint, random, false);

    let parts = build_fingerprinted_parts(
        resolved,
        random,
        server_name,
        public_key,
        alpn,
        omit_pq_key_shares,
        mlkem_encapsulation_key,
    );

    assemble_client_hello(
        random,
        session_id,
        &parts.cipher_suites,
        &parts.extensions,
        parts.needs_padding,
    )
}

pub(super) fn resolve_fingerprint(
    fingerprint: TlsFingerprint,
    random: &[u8; 32],
    require_hybrid: bool,
) -> TlsFingerprint {
    if fingerprint != TlsFingerprint::Random {
        return fingerprint;
    }
    let options: Vec<_> = TlsFingerprint::ALL
        .into_iter()
        .filter(|candidate| {
            candidate.is_concrete()
                && (!require_hybrid || candidate.offers_post_quantum_key_share())
        })
        .collect();
    options[usize::from(random[0]) % options.len()]
}

pub(super) fn assemble_client_hello(
    random: &[u8; 32],
    session_id: &[u8],
    cipher_suites: &[u8],
    extensions: &[u8],
    apply_boring_padding: bool,
) -> Vec<u8> {
    let mut hello = Vec::with_capacity(
        16 + random.len() + session_id.len() + cipher_suites.len() + extensions.len(),
    );
    hello.push(0x01);
    let length_offset = hello.len();
    hello.extend_from_slice(&[0x00, 0x00, 0x00]);
    push_u16(&mut hello, 0x0303);
    hello.extend_from_slice(random);
    hello.push(session_id.len() as u8);
    hello.extend_from_slice(session_id);
    push_u16(&mut hello, cipher_suites.len() as u16);
    hello.extend_from_slice(cipher_suites);
    hello.push(0x01);
    hello.push(0x00);

    let mut padded_extensions = extensions.to_vec();

    if apply_boring_padding {
        let unpadded_len = hello.len() + 2 + padded_extensions.len();
        if let Some(padding_len) = boring_padding_data_length(unpadded_len) {
            padded_extensions.extend_from_slice(&padding_ext(padding_len));
        }
    }

    push_u16(&mut hello, padded_extensions.len() as u16);
    hello.extend_from_slice(&padded_extensions);

    let body_len = hello.len() - 4;
    hello[length_offset] = (body_len >> 16) as u8;
    hello[length_offset + 1] = (body_len >> 8) as u8;
    hello[length_offset + 2] = body_len as u8;

    hello
}

pub fn build_quic_client_hello(
    random: &[u8; 32],
    server_name: &str,
    alpn: &[String],
    key_shares: &[(u16, &[u8])],
    quic_transport_params: &[u8],
    psk_extension: Option<&[u8]>,
    signature_algorithms: &[u16],
) -> Vec<u8> {
    let suites = cipher_suites_data(&[0x1301, 0x1302, 0x1303]);
    let groups: Vec<u16> = key_shares.iter().map(|(group, _)| *group).collect();

    let mut extensions = vec![
        build_sni_extension(server_name),
        supported_groups_ext(&groups),
        signature_algorithms_ext(signature_algorithms),
        alpn_ext(alpn),
        supported_versions_ext(&[0x0304]),
        psk_key_exchange_modes_ext(),
        key_share_ext(key_shares),
        extension(0x0039, quic_transport_params),
    ];

    if let Some(psk_extension) = psk_extension {
        extensions.push(psk_extension.to_vec());
    }

    assemble_client_hello(random, &[], &suites, &extensions.concat(), false)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct FingerprintParts {
    pub(super) cipher_suites: Vec<u8>,
    pub(super) extensions: Vec<u8>,
    pub(super) needs_padding: bool,
}

pub(super) fn build_fingerprinted_parts(
    fingerprint: TlsFingerprint,
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    omit_pq_key_shares: bool,
    mlkem_encapsulation_key: Option<&[u8]>,
) -> FingerprintParts {
    let resolved = if omit_pq_key_shares || mlkem_encapsulation_key.is_none() {
        fingerprint.without_post_quantum()
    } else {
        fingerprint
    };
    let mut parts = match resolved {
        TlsFingerprint::Chrome155 => build_chrome_155(
            random,
            server_name,
            public_key,
            alpn,
            omit_pq_key_shares,
            mlkem_encapsulation_key,
        ),
        TlsFingerprint::Chrome133 => build_chrome_133(
            random,
            server_name,
            public_key,
            alpn,
            omit_pq_key_shares,
            mlkem_encapsulation_key,
        ),
        TlsFingerprint::Firefox148 => build_firefox_148(
            random,
            server_name,
            public_key,
            alpn,
            omit_pq_key_shares,
            mlkem_encapsulation_key,
        ),
        TlsFingerprint::Safari26 => build_safari_26(
            random,
            server_name,
            public_key,
            alpn,
            omit_pq_key_shares,
            mlkem_encapsulation_key,
        ),
        TlsFingerprint::Edge85 => build_edge_85(random, server_name, public_key, alpn),
        TlsFingerprint::Android11 => build_android_11(server_name),
        TlsFingerprint::Qq11 => build_qq_11(random, server_name, public_key, alpn),
        TlsFingerprint::Browser360 => build_browser_360(server_name),
        TlsFingerprint::Chrome120 => build_chrome_120(random, server_name, public_key, alpn),
        TlsFingerprint::Chrome106 => build_chrome_106(random, server_name, public_key, alpn),
        TlsFingerprint::Plain => build_plain(server_name, public_key, alpn),
        TlsFingerprint::Firefox120 => build_firefox_120(random, server_name, public_key, alpn),
        TlsFingerprint::Safari16 => build_safari_16(random, server_name, public_key, alpn),
        TlsFingerprint::Ios14 => build_ios_14(random, server_name, public_key, alpn),
        TlsFingerprint::Edge106 => build_edge_106(random, server_name, public_key, alpn),
        TlsFingerprint::Random => panic!("random fingerprint must be resolved before dispatch"),
    };
    parts.extensions = with_protocols(parts.extensions, alpn);
    parts
}

/// An empty list is invalid, so a client without protocols sends no such extension.
fn with_protocols(extensions: Vec<u8>, alpn: Option<&[String]>) -> Vec<u8> {
    if alpn.is_none_or(|protocols| !protocols.is_empty()) {
        return extensions;
    }
    let mut extensions = &extensions[..];
    let mut kept = Vec::with_capacity(extensions.len());
    while let Some(&[a, b, c, d]) = extensions.first_chunk() {
        let length = 4 + usize::from(u16::from_be_bytes([c, d]));
        let (extension, rest) = extensions.split_at(length);
        if ![0x0010, 0x4469, 0x44CD].contains(&u16::from_be_bytes([a, b])) {
            kept.extend_from_slice(extension);
        }
        extensions = rest;
    }
    kept
}

const CHROME_155_TRUST_ANCHOR_IDS: [&[u8]; 28] = [
    &[0x82, 0xDF, 0x13, 0x02, 0x01],
    &[0x82, 0xDF, 0x13, 0x02, 0x06],
    &[0x82, 0xDF, 0x13, 0x02, 0x0D],
    &[0x82, 0xDF, 0x13, 0x02, 0x0E],
    &[0x82, 0xDF, 0x13, 0x02, 0x0F],
    &[0x82, 0xDF, 0x13, 0x02, 0x12],
    &[0x82, 0xDF, 0x13, 0x02, 0x13],
    &[0x82, 0xDF, 0x13, 0x02, 0x14],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x07],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x08],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x09],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x0A],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x0B],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x0C],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x0D],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x12],
    &[0x83, 0x9A, 0x64, 0x8C, 0x9B, 0x2D, 0x01, 0x13],
    &[0xD6, 0x79, 0x09, 0x01],
    &[0xD6, 0x79, 0x09, 0x04],
    &[0xD6, 0x79, 0x09, 0x05],
    &[0xD6, 0x79, 0x09, 0x06],
    &[0xD6, 0x79, 0x09, 0x07],
    &[0xD6, 0x79, 0x09, 0x08],
    &[0xD6, 0x79, 0x09, 0x0A],
    &[0xD6, 0x79, 0x09, 0x0B],
    &[0xD6, 0x79, 0x09, 0x0C],
    &[0xD6, 0x79, 0x09, 0x0D],
    &[0xD6, 0x79, 0x09, 0x0F],
];

fn build_chrome_155(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    omit_pq_key_shares: bool,
    mlkem_encapsulation_key: Option<&[u8]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let ech_payload_lens = [144, 176, 208, 240];
    let ech_payload_len = ech_payload_lens[usize::from(random[30]) % ech_payload_lens.len()];

    let hybrid;
    let groups: Vec<u16>;
    let key_shares: Vec<(u16, &[u8])>;
    match mlkem_encapsulation_key {
        Some(encapsulation_key) if !omit_pq_key_shares => {
            hybrid = mlkem768_hybrid_key_share(encapsulation_key, public_key);
            groups = vec![grease.group, 0x11EC, 0x001D, 0x0017, 0x0018];
            key_shares = vec![
                (grease.group, GREASE_KEY_SHARE),
                (0x11EC, &hybrid),
                (0x001D, public_key),
            ];
        }
        _ => {
            groups = vec![grease.group, 0x001D, 0x0017, 0x0018];
            key_shares = vec![(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)];
        }
    }

    let mut extensions = vec![
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&groups),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            grease.signature_algorithm,
            0x0904,
            0x0905,
            0x0906,
            0x0403,
            0x0804,
            0x0401,
            0x0503,
            0x0805,
            0x0501,
            0x0806,
            0x0601,
        ]),
        sct_ext(),
        key_share_ext(&key_shares),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0002]),
        application_settings_new_ext(&["h2"]),
        trust_anchors_ext(&CHROME_155_TRUST_ANCHOR_IDS),
        grease_ech_ext(random, 0x0001, 0x0001, ech_payload_len),
        trailing_grease_ext(grease.last_extension),
    ];

    shuffle_chrome_extensions(&mut extensions, random);

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: false,
    }
}

fn build_chrome_133(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    omit_pq_key_shares: bool,
    mlkem_encapsulation_key: Option<&[u8]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let ech_payload_lens = [144, 176, 208, 240];
    let ech_payload_len = ech_payload_lens[usize::from(random[30]) % ech_payload_lens.len()];

    let hybrid;
    let groups: Vec<u16>;
    let key_shares: Vec<(u16, &[u8])>;
    match mlkem_encapsulation_key {
        Some(encapsulation_key) if !omit_pq_key_shares => {
            hybrid = mlkem768_hybrid_key_share(encapsulation_key, public_key);
            groups = vec![grease.group, 0x11EC, 0x001D, 0x0017, 0x0018];
            key_shares = vec![
                (grease.group, GREASE_KEY_SHARE),
                (0x11EC, &hybrid),
                (0x001D, public_key),
            ];
        }
        _ => {
            groups = vec![grease.group, 0x001D, 0x0017, 0x0018];
            key_shares = vec![(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)];
        }
    }

    let mut extensions = vec![
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&groups),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        sct_ext(),
        key_share_ext(&key_shares),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0002]),
        application_settings_new_ext(&["h2"]),
        grease_ech_ext(random, 0x0001, 0x0001, ech_payload_len),
        trailing_grease_ext(grease.last_extension),
    ];

    shuffle_chrome_extensions(&mut extensions, random);

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_firefox_148(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    omit_pq_key_shares: bool,
    mlkem_encapsulation_key: Option<&[u8]>,
) -> FingerprintParts {
    let suites = cipher_suites_data(&[
        0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030, 0xC00A, 0xC009,
        0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
    ]);

    let p256_public_key = derive_p256_public_key(random);

    let ech_aead = if random[30].is_multiple_of(2) {
        0x0001
    } else {
        0x0003
    };

    let hybrid;
    let groups: Vec<u16>;
    let key_shares: Vec<(u16, &[u8])>;
    match mlkem_encapsulation_key {
        Some(encapsulation_key) if !omit_pq_key_shares => {
            hybrid = mlkem768_hybrid_key_share(encapsulation_key, public_key);
            groups = vec![0x11EC, 0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
            key_shares = vec![
                (0x11EC, &hybrid),
                (0x001D, public_key),
                (0x0017, &p256_public_key),
            ];
        }
        _ => {
            groups = vec![0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101];
            key_shares = vec![(0x001D, public_key), (0x0017, &p256_public_key)];
        }
    }

    let extensions = [
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&groups),
        ec_point_formats_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        delegated_credentials_ext(&[0x0403, 0x0503, 0x0603, 0x0203]),
        sct_ext(),
        key_share_ext(&key_shares),
        supported_versions_ext(&[0x0304, 0x0303]),
        signature_algorithms_ext(&[
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ]),
        psk_key_exchange_modes_ext(),
        record_size_limit_ext(0x4001),
        compress_cert_ext(&[0x0001, 0x0002, 0x0003]),
        grease_ech_ext(random, 0x0001, ech_aead, 239),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: false,
    }
}

fn build_safari_26(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    omit_pq_key_shares: bool,
    mlkem_encapsulation_key: Option<&[u8]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1302,
        0x1303,
        0x1301,
        0xC02C,
        0xC02B,
        0xCCA9,
        0xC030,
        0xC02F,
        0xCCA8,
        0xC00A,
        0xC009,
        0xC014,
        0xC013,
        0x009D,
        0x009C,
        0x0035,
        0x002F,
        0xC008,
        0xC012,
        0x000A,
    ]);

    let hybrid;
    let groups: Vec<u16>;
    let key_shares: Vec<(u16, &[u8])>;
    match mlkem_encapsulation_key {
        Some(encapsulation_key) if !omit_pq_key_shares => {
            hybrid = mlkem768_hybrid_key_share(encapsulation_key, public_key);
            groups = vec![grease.group, 0x11EC, 0x001D, 0x0017, 0x0018, 0x0019];
            key_shares = vec![
                (grease.group, GREASE_KEY_SHARE),
                (0x11EC, &hybrid),
                (0x001D, public_key),
            ];
        }
        _ => {
            groups = vec![grease.group, 0x001D, 0x0017, 0x0018, 0x0019];
            key_shares = vec![(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)];
        }
    }

    let extensions = [
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&groups),
        ec_point_formats_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
        sct_ext(),
        key_share_ext(&key_shares),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0001]),
        trailing_grease_ext(grease.last_extension),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_edge_85(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let extensions = [
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303, 0x0302, 0x0301]),
        compress_cert_ext(&[0x0002]),
        trailing_grease_ext(grease.last_extension),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_android_11(server_name: &str) -> FingerprintParts {
    let suites = cipher_suites_data(&[
        0xC02B, 0xC02C, 0xCCA9, 0xC02F, 0xC030, 0xCCA8, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F,
        0x0035,
    ]);

    let extensions = [
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: false,
    }
}

fn build_qq_11(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let extensions = [
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303, 0x0302, 0x0301]),
        compress_cert_ext(&[0x0002]),
        application_settings_ext(&["h2"]),
        trailing_grease_ext(grease.last_extension),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_browser_360(server_name: &str) -> FingerprintParts {
    let suites = cipher_suites_data(&[
        0xC00A, 0xC014, 0x0039, 0x006B, 0x0035, 0x003D, 0xC007, 0xC009, 0xC023, 0xC011, 0xC013,
        0xC027, 0x0033, 0x0067, 0x0032, 0x0005, 0x0004, 0x002F, 0x003C, 0x000A,
    ]);

    let extensions = [
        build_sni_extension(server_name),
        renegotiation_info_ext(),
        supported_groups_ext(&[0x0017, 0x0018, 0x0019]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        npn_ext(),
        alpn_ext(&["spdy/2", "spdy/3", "spdy/3.1", "http/1.1"]),
        fake_channel_id_old_ext(),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0401, 0x0501, 0x0201, 0x0403, 0x0503, 0x0203, 0x0402, 0x0202,
        ]),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: false,
    }
}

fn build_chrome_106(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let mut extensions = vec![
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0002]),
        application_settings_ext(&["h2"]),
        trailing_grease_ext(grease.last_extension),
    ];

    shuffle_chrome_extensions(&mut extensions, random);

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_plain(server_name: &str, public_key: &[u8], alpn: Option<&[String]>) -> FingerprintParts {
    let suites = cipher_suites_data(&[
        0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0xC013, 0xC014,
        0x009C, 0x009D, 0x002F, 0x0035,
    ]);

    let extensions = [
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        alpn_or_default_ext(alpn),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        key_share_ext(&[(0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[0x0304, 0x0303]),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: false,
    }
}

fn build_chrome_120(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let ech_payload_lens = [144, 176, 208, 240];
    let ech_payload_len = ech_payload_lens[usize::from(random[30]) % ech_payload_lens.len()];

    let mut extensions = vec![
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0002]),
        application_settings_ext(&["h2"]),
        grease_ech_ext(random, 0x0001, 0x0001, ech_payload_len),
        trailing_grease_ext(grease.last_extension),
    ];

    shuffle_chrome_extensions(&mut extensions, random);

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_firefox_120(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let suites = cipher_suites_data(&[
        0x1301, 0x1303, 0x1302, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030, 0xC00A, 0xC009,
        0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
    ]);

    let p256_public_key = derive_p256_public_key(random);
    let ech_aead = if random[30].is_multiple_of(2) {
        0x0001
    } else {
        0x0003
    };

    let extensions = [
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[0x001D, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        delegated_credentials_ext(&[0x0403, 0x0503, 0x0603, 0x0203]),
        key_share_ext(&[(0x001D, public_key), (0x0017, &p256_public_key)]),
        supported_versions_ext(&[0x0304, 0x0303]),
        signature_algorithms_ext(&[
            0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201,
        ]),
        psk_key_exchange_modes_ext(),
        record_size_limit_ext(0x4001),
        grease_ech_ext(random, 0x0001, ech_aead, 239),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: false,
    }
}

fn build_safari_16(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02C,
        0xC02B,
        0xCCA9,
        0xC030,
        0xC02F,
        0xCCA8,
        0xC00A,
        0xC009,
        0xC014,
        0xC013,
        0x009D,
        0x009C,
        0x0035,
        0x002F,
        0xC008,
        0xC012,
        0x000A,
    ]);

    let extensions = [
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018, 0x0019]),
        ec_point_formats_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303, 0x0302, 0x0301]),
        compress_cert_ext(&[0x0001]),
        trailing_grease_ext(grease.last_extension),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_ios_14(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02C,
        0xC02B,
        0xCCA9,
        0xC030,
        0xC02F,
        0xCCA8,
        0xC024,
        0xC023,
        0xC00A,
        0xC009,
        0xC028,
        0xC027,
        0xC014,
        0xC013,
        0x009D,
        0x009C,
        0x003D,
        0x003C,
        0x0035,
        0x002F,
        0xC008,
        0xC012,
        0x000A,
    ]);

    let extensions = [
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018, 0x0019]),
        ec_point_formats_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303, 0x0302, 0x0301]),
        trailing_grease_ext(grease.last_extension),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

fn build_edge_106(
    random: &[u8; 32],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> FingerprintParts {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let extensions = [
        grease_ext(grease.first_extension),
        build_sni_extension(server_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&[
            0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
        ]),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0002]),
        application_settings_ext(&["h2"]),
        trailing_grease_ext(grease.last_extension),
    ];

    FingerprintParts {
        cipher_suites: suites,
        extensions: extensions.concat(),
        needs_padding: true,
    }
}

pub fn clamp_supported_versions_to_tls12(hello: &[u8]) -> Vec<u8> {
    clamped_supported_versions(hello).unwrap_or_else(|| hello.to_vec())
}

fn clamped_supported_versions(hello: &[u8]) -> Option<Vec<u8>> {
    let read_u16 = |offset: usize| -> Option<usize> {
        hello
            .get(offset..offset + 2)
            .map(|bytes| usize::from(u16::from_be_bytes([bytes[0], bytes[1]])))
    };
    if hello.first() != Some(&0x01) {
        return None;
    }
    let mut position = 4 + 2 + 32;
    position += 1 + usize::from(*hello.get(position)?);
    position += 2 + read_u16(position)?;
    position += 1 + usize::from(*hello.get(position)?);
    let extensions_len_offset = position;
    let extensions_len = read_u16(position)?;
    let extensions_end = position + 2 + extensions_len;
    if extensions_end > hello.len() {
        return None;
    }
    let mut current = position + 2;
    while current + 4 <= extensions_end {
        let kind = read_u16(current)?;
        let data_len = read_u16(current + 2)?;
        let data_start = current + 4;
        let data_end = data_start + data_len;
        if data_end > extensions_end {
            return None;
        }
        if kind == 0x002B {
            let list_len = usize::from(*hello.get(data_start)?);
            if data_start + 1 + list_len != data_end || list_len % 2 != 0 {
                return None;
            }
            let versions: Vec<u16> = hello[data_start + 1..data_end]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .filter(|version| *version != 0x0304 && !is_grease(*version))
                .collect();
            if versions.is_empty() {
                return None;
            }
            let mut payload = vec![(versions.len() * 2) as u8];
            for version in versions {
                push_u16(&mut payload, version);
            }
            let mut result = hello[..current + 2].to_vec();
            push_u16(&mut result, payload.len() as u16);
            result.extend_from_slice(&payload);
            result.extend_from_slice(&hello[data_end..]);
            let shrink = data_len - payload.len();
            let new_extensions_len = (extensions_len - shrink) as u16;
            result[extensions_len_offset..extensions_len_offset + 2]
                .copy_from_slice(&new_extensions_len.to_be_bytes());
            let body_len = (result.len() - 4) as u32;
            result[1..4].copy_from_slice(&body_len.to_be_bytes()[1..]);
            return Some(result);
        }
        current = data_end;
    }
    None
}

pub fn wrap_in_tls_record(client_hello: &[u8]) -> Vec<u8> {
    let mut record = Vec::with_capacity(5 + client_hello.len());
    record.push(0x16);
    record.push(0x03);
    record.push(0x01);
    push_u16(&mut record, client_hello.len() as u16);
    record.extend_from_slice(client_hello);
    record
}

const ECH_SIGNATURE_ALGORITHMS: [u16; 8] = [
    0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
];

pub(super) fn build_ech_inner_hello(
    random: &[u8; 32],
    session_id: &[u8],
    server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
) -> Vec<u8> {
    let suites = cipher_suites_data(&[0x1301, 0x1302, 0x1303]);

    let extensions = [
        build_sni_extension(server_name),
        supported_groups_ext(&[0x001D, 0x0017, 0x0018]),
        signature_algorithms_ext(&ECH_SIGNATURE_ALGORITHMS),
        alpn_or_default_ext(alpn),
        key_share_ext(&[(0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[0x0304]),
        extension(super::ech::ECH_EXTENSION_CODEPOINT, &[0x01]),
    ];

    assemble_client_hello(
        random,
        session_id,
        &suites,
        &with_protocols(extensions.concat(), alpn),
        false,
    )
}

pub(super) fn build_ech_outer_hello(
    random: &[u8; 32],
    session_id: &[u8],
    public_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    ech_extension_data: &[u8],
) -> Vec<u8> {
    let grease = GreaseValues::derive(random);

    let suites = cipher_suites_data(&[
        grease.cipher,
        0x1301,
        0x1302,
        0x1303,
        0xC02B,
        0xC02F,
        0xC02C,
        0xC030,
        0xCCA9,
        0xCCA8,
        0xC013,
        0xC014,
        0x009C,
        0x009D,
        0x002F,
        0x0035,
    ]);

    let mut extensions = vec![
        grease_ext(grease.first_extension),
        build_sni_extension(public_name),
        extended_master_secret_ext(),
        renegotiation_info_ext(),
        supported_groups_ext(&[grease.group, 0x001D, 0x0017, 0x0018]),
        ec_point_formats_ext(),
        session_ticket_ext(),
        alpn_or_default_ext(alpn),
        status_request_ext(),
        signature_algorithms_ext(&ECH_SIGNATURE_ALGORITHMS),
        sct_ext(),
        key_share_ext(&[(grease.group, GREASE_KEY_SHARE), (0x001D, public_key)]),
        psk_key_exchange_modes_ext(),
        supported_versions_ext(&[grease.version, 0x0304, 0x0303]),
        compress_cert_ext(&[0x0002]),
        application_settings_ext(&["h2"]),
        extension(super::ech::ECH_EXTENSION_CODEPOINT, ech_extension_data),
        trailing_grease_ext(grease.last_extension),
    ];

    shuffle_chrome_extensions(&mut extensions, random);

    assemble_client_hello(
        random,
        session_id,
        &suites,
        &with_protocols(extensions.concat(), alpn),
        true,
    )
}

#[derive(Debug)]
pub(super) struct EchClientHello {
    pub(super) outer_message: Vec<u8>,
    pub(super) context: super::ech::EchClientContext,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn build_ech_client_hello(
    outer_random: &[u8; 32],
    inner_random: &[u8; 32],
    session_id: &[u8],
    inner_server_name: &str,
    public_key: &[u8],
    alpn: Option<&[String]>,
    config: &super::ech::EchConfig,
    cipher_suite: super::ech::EchCipherSuite,
) -> crate::Result<EchClientHello> {
    let mut context = super::ech::EchClientContext::new(config, cipher_suite)?;

    let inner_encoded_message =
        build_ech_inner_hello(inner_random, &[], inner_server_name, public_key, alpn);
    let encoded_inner = super::ech::encode_inner_client_hello(
        &inner_encoded_message,
        inner_server_name,
        config.max_name_length,
    )?;
    let ciphertext_len = encoded_inner.len() + super::ech::AEAD_TAG_LEN;

    let encapsulated_key = *context.encapsulated_key();
    let outer_hello = |payload: &[u8]| {
        build_ech_outer_hello(
            outer_random,
            session_id,
            &config.public_name,
            public_key,
            alpn,
            &super::ech::outer_extension_data(
                config.config_id,
                cipher_suite.kdf_id,
                cipher_suite.aead_id,
                &encapsulated_key,
                payload,
            ),
        )
    };
    let outer_for_associated_data = outer_hello(&vec![0u8; ciphertext_len]);
    let ciphertext = context.seal(&encoded_inner, &outer_for_associated_data[4..])?;
    let outer_message = outer_hello(&ciphertext);

    context.set_inner_hello(
        build_ech_inner_hello(
            inner_random,
            session_id,
            inner_server_name,
            public_key,
            alpn,
        ),
        *inner_random,
    );

    Ok(EchClientHello {
        outer_message,
        context,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_protocol_list_is_left_out() {
        let parts = |alpn: &[String]| {
            let parts = build_fingerprinted_parts(
                TlsFingerprint::DEFAULT,
                &[1; 32],
                "example.com",
                &[2; 32],
                Some(alpn),
                true,
                None,
            );
            let (mut rest, mut kinds) = (&parts.extensions[..], Vec::new());
            while let Some(&[a, b, c, d]) = rest.first_chunk() {
                kinds.push(u16::from_be_bytes([a, b]));
                rest = &rest[4 + usize::from(u16::from_be_bytes([c, d]))..];
            }
            kinds
        };
        let mut kinds = parts(&["h2".into()]);
        assert!(kinds.contains(&0x0010) && kinds.contains(&0x4469));
        kinds.retain(|kind| ![0x0010, 0x4469].contains(kind));
        assert_eq!(parts(&[]), kinds);
    }
}
