use ed25519_dalek::{SigningKey, VerifyingKey};

fn main() {
    let key = SigningKey::generate(&mut rand::rngs::OsRng);
    let _vk = VerifyingKey::from(&key);
}
