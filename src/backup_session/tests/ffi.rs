use super::*;

async fn ffi_session(
    fixture: &Fixture,
    seed: Vec<u8>,
) -> Result<Arc<BackupReadSession>, BackupReadError> {
    ffi_session_in(fixture, seed, None).await
}

async fn ffi_session_in(
    fixture: &Fixture,
    seed: Vec<u8>,
    key_domain: Option<&str>,
) -> Result<Arc<BackupReadSession>, BackupReadError> {
    BackupReadSession::ffi_new(
        fixture.url.clone(),
        "owned-store".into(),
        format!("{}/auth", fixture.url),
        seed,
        key_domain.map(str::to_string),
    )
    .await
}

#[tokio::test]
async fn exported_observation_gives_details_and_value_until_revoked() {
    let fixture = Fixture::new().await;
    let session = ffi_session(&fixture, vec![42; 64]).await.unwrap();
    let row = fixture.app_object(&session).await;
    let read = Arc::clone(&session).ffi_read(app(), 4096).await.unwrap();
    let details = read.ffi_details().unwrap().unwrap();
    assert_eq!(read.ffi_value().unwrap().unwrap(), b"complete archive");
    assert_eq!(details.storage_key, row.key);
    assert!(!format!("{details:?}").contains("complete archive"));
    let missing = Arc::clone(&session)
        .ffi_read(ldk(LdkNamespace::Monitors), 4096)
        .await
        .unwrap();
    assert!(missing.ffi_details().unwrap().is_none());
    assert!(missing.ffi_value().unwrap().is_none());

    session.ffi_revoke();
    assert!(matches!(read.ffi_details(), Err(BackupReadError::Revoked)));
    assert!(matches!(read.ffi_value(), Err(BackupReadError::Revoked)));
    assert!(matches!(
        Arc::clone(&session).ffi_read(app(), 4096).await,
        Err(BackupReadError::Revoked)
    ));
}

#[tokio::test]
async fn exported_session_refuses_a_seed_that_is_not_64_bytes() {
    let fixture = Fixture::new().await;
    for seed in [vec![42; 32], vec![42; 65], Vec::new()] {
        assert!(matches!(
            ffi_session(&fixture, seed).await,
            Err(BackupReadError::Read(VssError::InvalidData { .. }))
        ));
    }
    assert!(fixture.auth_keys.lock().await.is_empty());
}

#[tokio::test]
async fn exported_session_signs_for_its_key_domain() {
    let fixture = Fixture::new().await;
    assert!(ffi_session_in(&fixture, vec![42; 64], Some("bitkit.to"))
        .await
        .is_err());
    let session = ffi_session_in(&fixture, vec![42; 64], Some("localhost"))
        .await
        .unwrap();
    fixture.app_object(&session).await;
    let read = Arc::clone(&session).ffi_read(app(), 4096).await.unwrap();
    assert_eq!(read.ffi_value().unwrap().unwrap(), b"complete archive");
}

#[tokio::test]
async fn releasing_the_session_ends_its_observations() {
    let fixture = Fixture::new().await;
    let session = ffi_session(&fixture, vec![42; 64]).await.unwrap();
    fixture.app_object(&session).await;
    let read = Arc::clone(&session).ffi_read(app(), 4096).await.unwrap();
    assert!(read.ffi_value().unwrap().is_some());
    drop(session);
    assert!(matches!(read.ffi_details(), Err(BackupReadError::Revoked)));
    assert!(matches!(read.ffi_value(), Err(BackupReadError::Revoked)));
}
