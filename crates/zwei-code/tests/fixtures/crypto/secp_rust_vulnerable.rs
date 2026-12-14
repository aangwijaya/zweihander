use k256::ecdsa::{SigningKey, VerifyingKey};

fn main() {
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let _vk = VerifyingKey::from(&key);
}
