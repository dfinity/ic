use ic_cdk::api::time;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::Rng;
use rand_chacha::rand_core::SeedableRng;
use std::cell::RefCell;

thread_local! {
  static RNG: RefCell<ChaCha20Rng> = {
    let mut seed = [42; 32];
    // `time()` panics outside a canister, so unit tests use the constant seed.
    if cfg!(target_family = "wasm") {
      seed[..8].copy_from_slice(&time().to_le_bytes());
    }
    RefCell::new(ChaCha20Rng::from_seed(seed))
  };
}

/// Fills `dest` with bytes from the canister's random number generator.
pub fn fill_bytes(dest: &mut [u8]) {
    RNG.with(|rng| rng.borrow_mut().fill_bytes(dest));
}
