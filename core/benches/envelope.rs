//! Times `seal`, `open`, `seal_response` and `open_response` for three body sizes. Run it with
//! `cargo bench -p envelopeq-core --bench envelope`.
//!
//! It has no threshold and CI only compiles it: shared runners are too noisy. Compare two
//! numbers only if they come from the same idle machine.

#[allow(dead_code, reason = "the vector tests use the rest")]
#[path = "../tests/common/mod.rs"]
mod common;

use std::error::Error;
use std::hint::black_box;
use std::time::{Duration, Instant};

use common::{Fixed, hex};
use envelopeq_core::{
    BoundValues, EnvelopeError, HDR_LEN, MAX_ENVELOPE_SIZE, Response, Suite, open, open_response,
    parse_request, seal, seal_response,
};
use serde_json::Value;

const REQUEST: &str = include_str!("../../test-vectors/v1/request.json");
const SUITE: Suite = Suite::XWingSha256Aes256Gcm;
/// By time, not by calls: a CPU needs a while to reach its full clock speed.
const WARM_UP: Duration = Duration::from_millis(200);
const RUNS: usize = 101;

/// Prints the median and the slowest of `RUNS` calls. Dropping the result is not timed.
fn measure<T>(
    name: &str,
    size: usize,
    mut call: impl FnMut() -> Result<T, EnvelopeError>,
) -> Result<(), EnvelopeError> {
    let mut times = [Duration::ZERO; RUNS];
    let start = Instant::now();
    while start.elapsed() < WARM_UP {
        black_box(call()?);
    }
    for time in &mut times {
        let start = Instant::now();
        let result = black_box(call()?);
        *time = start.elapsed();
        drop(result);
    }
    times.sort_unstable();
    let us = |t: Duration| t.as_secs_f64() * 1e6;
    let (median, slowest) = (us(times[RUNS / 2]), us(times[RUNS - 1]));
    println!("{name:<14} {size:>9} {median:>12.1} {slowest:>12.1}");
    Ok(())
}

fn main() -> Result<(), Box<dyn Error>> {
    // The public test key of the vectors.
    let request: Value = serde_json::from_str(REQUEST)?;
    let key = &request["server"]["keys"][0];
    let (public_key, private_key) = (hex(&key["public_key"]), hex(&key["private_key"]));
    let key_id = hex(&key["key_id"])
        .try_into()
        .map_err(|_| "key_id is not 16 bytes")?;
    let content_type = b"application/json";
    let bound = BoundValues::new(b"POST", b"/v1/transfers", content_type)?;

    println!("{RUNS} runs, times in microseconds");
    println!(
        "{:<14} {:>9} {:>12} {:>12}",
        "operation", "bytes", "median", "slowest"
    );
    let largest = MAX_ENVELOPE_SIZE - HDR_LEN - SUITE.nenc() - SUITE.nt();
    for size in [1024, 64 * 1024, largest] {
        let plaintext = vec![0x42; size];
        // Fixed bytes in place of randomness: only for a benchmark, with a public test key.
        let seal = || {
            let rng = Fixed(vec![7; 64]);
            let max = MAX_ENVELOPE_SIZE;
            seal(&public_key, &key_id, SUITE, &bound, &plaintext, max, rng)
        };
        measure("seal", size, seal)?;

        let (envelope, client) = seal()?;
        let parts = parse_request(&envelope, MAX_ENVELOPE_SIZE)?;
        let open = || open(&parts, &private_key, &bound);
        measure("open", size, open)?;

        let (opened, server) = open()?;
        let seal_response = || {
            let mut rng = Fixed(vec![7; 32]);
            seal_response(&server, 200, content_type, &plaintext, &mut rng)
        };
        measure("seal_response", size, seal_response)?;

        let body = seal_response()?;
        let response = Response {
            status: 200,
            content_type: Some(b"application/envelopeq-response"),
            content_encoding: None,
            envelopeq_content_type: Some(content_type),
            body: &body,
        };
        let open_response = || open_response(&client, &response, body.len());
        measure("open_response", size, open_response)?;

        // Not `assert_eq!`: it would print the plaintext.
        if *opened != plaintext || *open_response()? != plaintext {
            return Err("the round trip changed the plaintext".into());
        }
    }
    Ok(())
}
