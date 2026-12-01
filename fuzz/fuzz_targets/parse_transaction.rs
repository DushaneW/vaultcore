#![no_main]
use bitcoin::consensus::serialize;
use libfuzzer_sys::fuzz_target;
use vaultcore_bitcoin::transaction::parse_transaction;

fuzz_target!(|data: &[u8]| {
    if let Ok(tx) = parse_transaction(data) {
        // Decoding rejects trailing bytes, so anything accepted must
        // re-encode to exactly the input.
        assert_eq!(serialize(&tx), data);
    }
});
