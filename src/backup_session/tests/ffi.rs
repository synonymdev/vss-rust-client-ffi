use super::*;

async fn ffi_session(
    fixture: &Fixture,
    seed: Vec<u8>,
) -> Result<Arc<BackupReadSession>, BackupReadError> {
    BackupReadSession::ffi_new(
        fixture.url.clone(),
        "owned-store".into(),
        format!("{}/auth", fixture.url),
        seed,
    )
    .await
}

#[tokio::test]
async fn exported_session_reads_receipts_and_keeps_owner_checks() {
    let fixture = Fixture::new().await;
    let session = ffi_session(&fixture, vec![42; 64]).await.unwrap();
    let row = fixture.app_object(&session).await;
    let read = Arc::clone(&session).ffi_read(app(), 4096).await.unwrap();
    let receipt = session.ffi_receipt(Arc::clone(&read)).unwrap().unwrap();
    assert_eq!(receipt.value, b"complete archive");
    assert_eq!(receipt.storage_key, row.key);
    let missing = Arc::clone(&session)
        .ffi_read(ldk(LdkNamespace::Monitors), 4096)
        .await
        .unwrap();
    assert!(session.ffi_receipt(missing).unwrap().is_none());

    let other = ffi_session(&fixture, vec![42; 64]).await.unwrap();
    assert!(matches!(
        other.ffi_receipt(Arc::clone(&read)),
        Err(BackupReadError::DifferentOwner)
    ));
    session.ffi_revoke();
    assert!(matches!(
        session.ffi_receipt(read),
        Err(BackupReadError::Revoked)
    ));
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
