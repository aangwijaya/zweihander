use zwei_core::{Confidence, Exposure};

#[test]
fn is_outside_for_every_exposure() {
    assert!(Exposure::Internet.is_outside());
    assert!(Exposure::Repo.is_outside());
    assert!(Exposure::Content.is_outside());
    assert!(!Exposure::Network.is_outside());
    assert!(!Exposure::Local.is_outside());
}

#[test]
fn exposure_serializes_lowercase() {
    let cases = [
        (Exposure::Internet, "\"internet\""),
        (Exposure::Repo, "\"repo\""),
        (Exposure::Content, "\"content\""),
        (Exposure::Network, "\"network\""),
        (Exposure::Local, "\"local\""),
    ];
    for (exposure, json) in cases {
        assert_eq!(serde_json::to_string(&exposure).unwrap(), json);
        assert_eq!(serde_json::from_str::<Exposure>(json).unwrap(), exposure);
    }
}

#[test]
fn downgrade_for_every_confidence() {
    assert_eq!(Confidence::Confirmed.downgrade(), Confidence::High);
    assert_eq!(Confidence::High.downgrade(), Confidence::Medium);
    assert_eq!(Confidence::Medium.downgrade(), Confidence::Low);
    assert_eq!(Confidence::Low.downgrade(), Confidence::Low);
}

#[test]
fn exposure_reexported_from_module() {
    let e: zwei_core::exposure::Exposure = Exposure::Local;
    assert_eq!(e, zwei_core::Exposure::Local);
}
