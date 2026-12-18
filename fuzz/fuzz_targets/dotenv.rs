#![no_main]
//! A `.env` file for `import`. The pairs that parse must write back with `to_dotenv` to a file
//! that parses to the same pairs.

use bitfort_core::dotenv;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Ok(parsed) = dotenv::parse(text) else {
        return;
    };
    let pairs: Vec<(&str, &str)> = parsed
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let written = dotenv::to_dotenv(pairs.iter().copied()).unwrap();
    let again = dotenv::parse(&written).unwrap();
    let again: Vec<(&str, &str)> = again
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    assert_eq!(again, pairs);
});
