use super::*;

const UNLOCKED: &[u8] = &[0xbf, 0x83, 0x7d];
const APP_ID: &[u8] = &[0xbf, 0x85, 0x45];

fn tlv(tag: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();

    match u16::try_from(body.len()).unwrap() {
        len @ 0..=127 => out.push(len as u8),
        len => out.extend([0x82, (len >> 8) as u8, len as u8]),
    }

    out.extend(body);

    out
}

fn list(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x30], &items.concat())
}

fn null_flag() -> Vec<u8> {
    tlv(UNLOCKED, &[0x05, 0x00])
}

fn app_id(digests: &[&[u8]]) -> Vec<u8> {
    let digests: Vec<_> = digests.iter().map(|d| tlv(&[0x04], d)).collect();
    let id = list(&[tlv(&[0x31], &[]), tlv(&[0x31], &digests.concat())]);

    tlv(APP_ID, &tlv(&[0x04], &id))
}

fn description(software: &[Vec<u8>], hardware: &[Vec<u8>]) -> Vec<u8> {
    list(&[
        tlv(&[0x02], &[4]),
        tlv(&[0x0a], &[1]),
        tlv(&[0x02], &[4]),
        tlv(&[0x0a], &[2]),
        tlv(&[0x04], b"challenge"),
        tlv(&[0x04], &[]),
        list(software),
        list(hardware),
    ])
}

#[test]
fn unlocked_device_required_counts_in_either_list() {
    let software = parse(&description(&[null_flag()], &[])).unwrap();
    let hardware = parse(&description(&[], &[null_flag()])).unwrap();
    let absent = parse(&description(&[], &[])).unwrap();

    assert!(software.unlocked_device_required);
    assert!(hardware.unlocked_device_required);
    assert!(!absent.unlocked_device_required);
    assert_eq!(software.challenge, b"challenge");
    assert_eq!(
        software.attestation_security_level,
        SecurityLevel::TrustedEnvironment
    );
    assert_eq!(software.key_mint_security_level, SecurityLevel::StrongBox);
}

#[test]
fn a_primitive_unlocked_tag_is_not_the_flag() {
    let primitive = tlv(&[0x9f, 0x83, 0x7d], &[]);

    let parsed = parse(&description(&[primitive], &[])).unwrap();

    assert!(!parsed.unlocked_device_required);
}

#[test]
fn an_unlocked_flag_that_is_not_null_is_an_error() {
    let not_null = tlv(UNLOCKED, &[0x01, 0x01, 0xff]);

    assert!(parse(&description(&[not_null], &[])).is_err());
}

#[test]
fn the_app_id_counts_only_in_the_software_list() {
    let hardware = parse(&description(&[], &[app_id(&[b"a"])])).unwrap();
    let software = parse(&description(&[app_id(&[b"a", b"b"])], &[])).unwrap();

    assert!(hardware.app_signature_digests.is_empty());
    assert_eq!(
        software.app_signature_digests,
        [b"a".to_vec(), b"b".to_vec()]
    );
}

#[test]
fn a_repeated_app_id_is_an_error() {
    let twice = description(&[app_id(&[b"a"]), app_id(&[b"b"])], &[]);

    assert!(parse(&twice).is_err());
}

#[test]
fn unknown_tags_are_ignored() {
    let unknown = tlv(&[0xbf, 0x81, 0x00], &[0x05, 0x00]);

    assert!(parse(&description(&[unknown], &[])).is_ok());
}
