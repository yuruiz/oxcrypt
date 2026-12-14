#![cfg(feature = "async")]

use oxcrypt_core::{
    crypto::keys::MasterKey,
    fs::{recovery, streaming::editor::VaultFileEditor},
    vault::{DirId, config::CipherCombo},
};

#[tokio::test]
async fn recovery_copies_preserve_destination_and_contents() {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("recovery");
    let key = MasterKey::random().unwrap();
    let dir = DirId::from_raw("6636fd0c-2e0c-4c7f-9fa2-513d250dec9a");
    let saved = recovery::save(&root, &key, &dir, "buffered.txt", b"buffered data")
        .await
        .unwrap();
    let mut editor = VaultFileEditor::create(&key, CipherCombo::SivGcm, temp.path()).unwrap();
    editor.write(0, b"edited data").unwrap();
    let edited = recovery::save_editor(&root, &key, &dir, "edited.txt", &mut editor).unwrap();

    for (copy, name, contents) in [
        (saved, "buffered.txt", b"buffered data".as_slice()),
        (edited, "edited.txt", b"edited data".as_slice()),
    ] {
        let output = temp.path().join(name);
        let metadata = recovery::export(&copy, &key, &output).unwrap();
        assert_eq!(metadata.directory_id, dir.as_str());
        assert_eq!(metadata.filename, name);
        assert_eq!(std::fs::read(output).unwrap(), contents);
    }
}
