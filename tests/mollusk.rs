//! Execution tests for the std layer under Mollusk: the fixture program and
//! vault example are assembled with `charybdis build` (so `sbpf` must be on
//! PATH — the tests self-skip otherwise) and then driven through the real
//! runtime. This is the only place the sha256 PDA recipe, the PDA-signed
//! CreateAccount, and the dispatch/validation macros are *executed* rather
//! than assembled.

use {
    mollusk_svm::{Mollusk, result::ProgramResult},
    solana_account::Account,
    solana_instruction::{AccountMeta, Instruction},
    solana_pubkey::Pubkey,
    solana_system_interface::program as system_program,
    std::{env, fs, path::Path, process::Command, sync::OnceLock},
};

const PROGRAM_ID: Pubkey = Pubkey::new_from_array([7u8; 32]);
const OWNER: Pubkey = Pubkey::new_from_array([9u8; 32]);
const INIT: u8 = 0;
const CHECK: u8 = 1;
const INIT_PUSH: u8 = 2;
const VAULT_LAMPORTS: u64 = 10_000_000;

/// Assemble one source file as a `vault` program in a scratch project and
/// return its ELF, or `None` when `sbpf` is not installed.
fn build_program(tag: &str, config: &Path, source: &Path) -> Option<Vec<u8>> {
    if Command::new("sbpf").arg("--version").output().is_err() {
        eprintln!("skipped: sbpf not on PATH");
        return None;
    }
    let dir = env::temp_dir().join(format!("charybdis-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src/vault")).unwrap();
    fs::copy(config, dir.join("charybdis.toml")).unwrap();
    fs::copy(source, dir.join("src/vault/vault.s")).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_charybdis"))
        .arg("build")
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "charybdis build failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    let elf = fs::read(dir.join("deploy/vault.so")).unwrap();
    let _ = fs::remove_dir_all(&dir);
    Some(elf)
}

/// Built once: tests run in parallel and would race on the scratch project.
fn build_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/mollusk");
        build_program(
            "mollusk",
            &fixture.join("charybdis.toml"),
            &fixture.join("src/vault/vault.s"),
        )
    })
    .as_deref()
}

fn build_vault_example() -> Option<Vec<u8>> {
    let example = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/vault");
    build_program(
        "vault-example",
        &example.join("charybdis.toml"),
        &example.join("vault.s"),
    )
}

fn mollusk(elf: &[u8]) -> Mollusk {
    let loader: Pubkey = "BPFLoaderUpgradeab1e11111111111111111111111"
        .parse()
        .unwrap();
    let mut mollusk = Mollusk::default();
    mollusk.add_program_with_loader_and_elf(&PROGRAM_ID, &loader, elf);
    mollusk
}

fn system_account() -> Account {
    Account {
        lamports: 1,
        data: b"system_program".to_vec(),
        owner: "NativeLoader1111111111111111111111111111111"
            .parse()
            .unwrap(),
        executable: true,
        rent_epoch: 0,
    }
}

fn wallet(lamports: u64) -> Account {
    Account {
        lamports,
        owner: system_program::ID,
        ..Account::default()
    }
}

fn instruction(data: Vec<u8>, owner_signs: bool, vault: Pubkey) -> Instruction {
    Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(OWNER, owner_signs),
            AccountMeta::new(vault, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ],
        data,
    }
}

#[test]
fn vault_example_dispatches_deposit() {
    let Some(elf) = build_vault_example() else {
        return;
    };
    let mollusk = mollusk(&elf);
    let vault = Pubkey::new_from_array([3u8; 32]);
    let owner_lamports = 1_000_000;
    let amount = 123_456u64;
    let accounts = vec![
        (OWNER, wallet(owner_lamports)),
        (vault, wallet(0)),
        (system_program::ID, system_account()),
    ];
    let mut data = vec![0];
    data.extend_from_slice(&amount.to_le_bytes());

    let result = mollusk.process_instruction(&instruction(data, true, vault), &accounts);
    assert_eq!(
        result.program_result,
        ProgramResult::Success,
        "deposit: {:?}",
        result.raw_result
    );
    assert_eq!(result.get_account(&vault).unwrap().lamports, amount);
    assert_eq!(
        result.get_account(&OWNER).unwrap().lamports,
        owner_lamports - amount
    );
}

/// The STD_CPI_BEGIN / PUSH / INVOKE builder does the same PDA-signed
/// CreateAccount as STD_SYS_CREATE_ACCOUNT: same account, same bump.
#[test]
fn cpi_builder_matches_create_account() {
    let Some(elf) = build_fixture() else { return };
    let mollusk = mollusk(elf);
    let (vault, bump) = Pubkey::find_program_address(&[b"vault", OWNER.as_ref()], &PROGRAM_ID);
    let accounts = vec![
        (OWNER, wallet(1_000_000_000)),
        (vault, wallet(0)),
        (system_program::ID, system_account()),
    ];

    let mut created = Vec::new();
    for disc in [INIT, INIT_PUSH] {
        let result = mollusk.process_instruction(&instruction(vec![disc], true, vault), &accounts);
        assert_eq!(
            result.program_result,
            ProgramResult::Success,
            "disc {disc}: {:?}",
            result.raw_result
        );
        eprintln!("disc {disc}: {} CU", result.compute_units_consumed);
        created.push(result.get_account(&vault).unwrap().clone());
    }
    assert_eq!(created[1].owner, PROGRAM_ID);
    assert_eq!(created[1].lamports, VAULT_LAMPORTS);
    assert_eq!(created[1].data.len(), 41);
    assert_eq!(created[1].data[40], bump);
    assert_eq!(created[0], created[1]);

    // the vault is pushed as signer, but only its seeds can make that true
    let impostor = Pubkey::new_from_array([3u8; 32]);
    let accounts = vec![
        (OWNER, wallet(1_000_000_000)),
        (impostor, wallet(0)),
        (system_program::ID, system_account()),
    ];
    let result =
        mollusk.process_instruction(&instruction(vec![INIT_PUSH], true, impostor), &accounts);
    assert!(matches!(result.program_result, ProgramResult::Failure(_)));
}

#[test]
fn init_then_check_runs_end_to_end() {
    let Some(elf) = build_fixture() else { return };
    let mollusk = mollusk(elf);
    let (vault, bump) = Pubkey::find_program_address(&[b"vault", OWNER.as_ref()], &PROGRAM_ID);

    // init: canonical-bump find, PDA-signed CreateAccount, bump stored
    let accounts = vec![
        (OWNER, wallet(1_000_000_000)),
        (vault, wallet(0)),
        (system_program::ID, system_account()),
    ];
    let result = mollusk.process_instruction(&instruction(vec![INIT], true, vault), &accounts);
    assert_eq!(
        result.program_result,
        ProgramResult::Success,
        "init: {:?}",
        result.raw_result
    );
    let created = result.get_account(&vault).unwrap();
    assert_eq!(
        created.owner, PROGRAM_ID,
        "vault owned by the program after create"
    );
    assert_eq!(created.lamports, VAULT_LAMPORTS);
    assert_eq!(created.data.len(), 41);
    assert_eq!(created.data[40], bump, "stored bump is the canonical one");
    let init_cu = result.compute_units_consumed;

    // check: stored-bump verify via the sha256 recipe, then a transfer
    let amount: u64 = 123_456;
    let mut data = vec![CHECK];
    data.extend_from_slice(&amount.to_le_bytes());
    let accounts = vec![
        (OWNER, result.get_account(&OWNER).unwrap().clone()),
        (vault, created.clone()),
        (system_program::ID, system_account()),
    ];
    let result = mollusk.process_instruction(&instruction(data.clone(), true, vault), &accounts);
    assert_eq!(
        result.program_result,
        ProgramResult::Success,
        "check: {:?}",
        result.raw_result
    );
    assert_eq!(
        result.get_account(&vault).unwrap().lamports,
        VAULT_LAMPORTS + amount
    );
    let check_cu = result.compute_units_consumed;
    eprintln!("compute units: init {init_cu}, check {check_cu}");
    assert!(
        check_cu < init_cu,
        "the hash-based check must be cheaper than the syscall find"
    );

    // wrong account for the same seeds: the recomputed hash does not match
    let impostor = Pubkey::new_from_array([3u8; 32]);
    let mut fake = created.clone();
    fake.lamports = VAULT_LAMPORTS;
    let accounts = vec![
        (OWNER, wallet(1_000_000_000)),
        (impostor, fake),
        (system_program::ID, system_account()),
    ];
    let result = mollusk.process_instruction(&instruction(data.clone(), true, impostor), &accounts);
    assert!(
        matches!(result.program_result, ProgramResult::Failure(_)),
        "impostor account must be rejected, got {:?}",
        result.program_result
    );

    // wrong stored bump: same account, hash of a different bump
    let mut tampered = created.clone();
    tampered.data[40] = bump.wrapping_add(1);
    let accounts = vec![
        (OWNER, wallet(1_000_000_000)),
        (vault, tampered),
        (system_program::ID, system_account()),
    ];
    let result = mollusk.process_instruction(&instruction(data, true, vault), &accounts);
    assert!(
        matches!(result.program_result, ProgramResult::Failure(_)),
        "tampered bump must be rejected, got {:?}",
        result.program_result
    );

    // init without the owner's signature: STD_REQUIRE_SIGNER exits
    let accounts = vec![
        (OWNER, wallet(1_000_000_000)),
        (vault, wallet(0)),
        (system_program::ID, system_account()),
    ];
    let result = mollusk.process_instruction(&instruction(vec![INIT], false, vault), &accounts);
    assert!(
        matches!(result.program_result, ProgramResult::Failure(_)),
        "unsigned init must be rejected, got {:?}",
        result.program_result
    );

    // Empty data and unknown one-byte discriminators are owned by DISPATCH.
    let result = mollusk.process_instruction(&instruction(vec![], true, vault), &accounts);
    assert!(matches!(result.program_result, ProgramResult::Failure(_)));

    let result = mollusk.process_instruction(&instruction(vec![9], true, vault), &accounts);
    assert!(matches!(result.program_result, ProgramResult::Failure(_)));
}
