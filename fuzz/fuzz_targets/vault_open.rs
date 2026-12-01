#![no_main]
use libfuzzer_sys::fuzz_target;
use vaultcore_vault::{open, read_params};

fuzz_target!(|data: &[u8]| {
    // Keep each run fast: real cost parameters are tested elsewhere.
    if let Ok(params) = read_params(data) {
        if params.m_cost_kib > 1024 || params.t_cost > 2 {
            return;
        }
    }
    let _ = open(data, b"fuzz");
});
