use vaultcore_vault::{open, read_params, seal, KdfParams};

#[test]
fn seals_and_opens_with_minimum_params() {
    let blob = seal(
        b"twelve words go here",
        b"a long passphrase",
        KdfParams::MINIMUM,
    )
    .unwrap();
    assert_eq!(read_params(&blob).unwrap(), KdfParams::MINIMUM);
    assert_eq!(
        open(&blob, b"a long passphrase").unwrap().as_slice(),
        b"twelve words go here"
    );
}
