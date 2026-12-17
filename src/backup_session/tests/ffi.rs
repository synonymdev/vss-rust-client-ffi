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
async fn exported_migration_flow_prepares_and_reconciles_through_the_session() {
    let fixture = Fixture::new().await;
    let session = ffi_session(&fixture, vec![42; 64]).await.unwrap();
    fixture.app_object(&session).await;
    let app_status = Arc::clone(&session)
        .ffi_read_migration_state(BackupDomain::App)
        .await
        .unwrap();
    let ldk_status = Arc::clone(&session)
        .ffi_read_migration_state(BackupDomain::Ldk)
        .await
        .unwrap();
    let state = app_status.ffi_state().unwrap();
    assert!(matches!(state.policy, MigrationPolicyInfo::Legacy));
    assert_eq!(state.store_id, "owned-store");
    let archive = Arc::clone(&session).ffi_read(app(), 4096).await.unwrap();

    let input = |id: &str| MigrationPreparationInput {
        migration_id: id.into(),
        app_status: Arc::clone(&app_status),
        ldk_status: Arc::clone(&ldk_status),
        archive: Arc::clone(&archive),
        initial_head_key: "backup/head/v1".into(),
        components: Vec::new(),
    };
    assert!(matches!(
        session.ffi_prepare_migration(input("not-a-uuid"), b"complete snapshot".to_vec()),
        Err(MigrationPreparationError::InvalidInput { .. })
    ));
    let prepared = session
        .ffi_prepare_migration(
            input("9b1b6d9f-4a9e-40ca-8e77-c1d8e6dd48fb"),
            b"complete snapshot".to_vec(),
        )
        .unwrap();
    let info = session
        .ffi_prepared_migration(Arc::clone(&prepared))
        .unwrap();
    assert_eq!(info.migration_id, "9b1b6d9f-4a9e-40ca-8e77-c1d8e6dd48fb");
    assert_eq!(info.proposal_sha256.len(), 64);
    let app_store = info
        .stores
        .iter()
        .find(|s| s.domains.contains(&BackupDomain::App))
        .unwrap();
    // The head is stored under the original app key's obfuscated name, encrypted.
    let head = app_store.initial_head.as_ref().unwrap();
    assert_eq!(head.key, session.app.build_key("backup/head/v1"));
    assert!(!head.encrypted_value.is_empty());
    assert_eq!(
        app_store
            .archive
            .as_ref()
            .unwrap()
            .ciphertext_sha256
            .as_ref()
            .unwrap()
            .len(),
        64
    );

    let other = ffi_session(&fixture, vec![42; 64]).await.unwrap();
    assert!(matches!(
        other.ffi_prepared_migration(Arc::clone(&prepared)),
        Err(MigrationPreparationError::Ownership(
            BackupReadError::DifferentOwner
        ))
    ));
    assert_eq!(
        Arc::clone(&session)
            .ffi_reconcile_migration(Arc::clone(&prepared))
            .await
            .unwrap(),
        MigrationReconciliation::ObservedUncommitted
    );
    // Reconciliation reads leave preparation from the earlier statuses stale.
    assert!(matches!(
        session.ffi_prepared_migration(prepared),
        Err(MigrationPreparationError::StalePolicy)
    ));

    session.ffi_revoke();
    assert!(matches!(
        app_status.ffi_state(),
        Err(BackupReadError::Revoked)
    ));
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
