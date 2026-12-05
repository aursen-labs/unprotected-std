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

// ============================================================================
// Comprehensive execution tests for the full std library
// ============================================================================

const ECHO_PROGRAM_ID: Pubkey = Pubkey::new_from_array([8u8; 32]);

fn build_stdlib_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/mollusk");
        build_program(
            "stdlib",
            &fixture.join("charybdis.toml"),
            &fixture.join("src/stdlib/stdlib.s"),
        )
    })
    .as_deref()
}

fn build_echo_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/mollusk");
        build_program(
            "echo",
            &fixture.join("charybdis.toml"),
            &fixture.join("src/echo/echo.s"),
        )
    })
    .as_deref()
}

fn build_dispatch8_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/mollusk");
        build_program(
            "dispatch8",
            &fixture.join("charybdis.toml"),
            &fixture.join("src/dispatch8/dispatch8.s"),
        )
    })
    .as_deref()
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

fn hex_bytes(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn dispatch8_routes_and_rejects() {
    let Some(elf) = build_dispatch8_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let alpha = 0x1122334455667788u64.to_le_bytes().to_vec();
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: alpha,
        },
        &[],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.return_data, vec![0xaa]);

    let mut beta = 0xaabbccddeeff0011u64.to_le_bytes().to_vec();
    beta.extend_from_slice(&[1, 2, 3]);
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: beta,
        },
        &[],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.return_data, vec![0xbb]);

    // Too short (< 8 bytes) rejected
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: vec![1, 2, 3, 4, 5, 6, 7],
        },
        &[],
    );
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Unknown 8-byte discriminator rejected
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: 0xdeadbeefcafebabeu64.to_le_bytes().to_vec(),
        },
        &[],
    );
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));
}

#[test]
fn stdlib_assert_guards() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let data_key = Pubkey::new_from_array([10u8; 32]);
    let sys_owned = Pubkey::new_from_array([11u8; 32]);
    let mut owned_acct = Account {
        lamports: 1_000_000,
        data: vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        owner: PROGRAM_ID,
        ..Account::default()
    };

    let make_ix = |mode: u8, extra_len: usize, dup: bool, drop_last: bool| {
        let mut data = vec![0u8, mode];
        data.resize(2 + extra_len, 0);
        let mut metas = vec![
            AccountMeta::new(data_key, false),
            AccountMeta::new(if dup { data_key } else { sys_owned }, false),
            AccountMeta::new_readonly(system_program::ID, false),
        ];
        if drop_last {
            metas.pop();
        }
        Instruction {
            program_id: PROGRAM_ID,
            accounts: metas,
            data,
        }
    };

    let accounts = vec![
        (data_key, owned_acct.clone()),
        (sys_owned, wallet(1_000)),
        (system_program::ID, system_account()),
    ];

    // Valid mode 0 (all base guards + exact ix len 10)
    let res = mollusk.process_instruction(&make_ix(0, 8, false, false), &accounts);
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );

    // Valid mode 2 (DISC8 == 0x0807060504030201)
    let res = mollusk.process_instruction(&make_ix(2, 8, false, false), &accounts);
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );

    // Wrong DISC8 fails
    let mut bad_disc = accounts.clone();
    bad_disc[0].1.data[0] = 0xff;
    let res = mollusk.process_instruction(&make_ix(2, 8, false, false), &bad_disc);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Valid mode 1 (DISC1 == 0x42)
    owned_acct.data[0] = 0x42;
    let mut disc1_accts = accounts.clone();
    disc1_accts[0].1 = owned_acct.clone();
    let res = mollusk.process_instruction(&make_ix(1, 8, false, false), &disc1_accts);
    assert_eq!(res.program_result, ProgramResult::Success);

    // Too few accounts fails STD_REQUIRE_NUM_ACCOUNTS
    let res = mollusk.process_instruction(&make_ix(0, 8, false, true), &accounts[..2]);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Duplicate account fails STD_REQUIRE_NOT_DUP
    let res = mollusk.process_instruction(&make_ix(0, 8, true, false), &accounts);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Wrong ix_data exact length fails STD_REQUIRE_IX_DATA_LEN
    let res = mollusk.process_instruction(&make_ix(0, 4, false, false), &accounts);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Short account data (< 8 bytes) fails STD_REQUIRE_DATA_LEN_MIN
    let mut short_accts = accounts.clone();
    short_accts[0].1.data = vec![1, 2, 3];
    let res = mollusk.process_instruction(&make_ix(0, 8, false, false), &short_accts);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Wrong owner on system-owned account fails STD_REQUIRE_SYSTEM_OWNER
    let mut bad_owner = accounts.clone();
    bad_owner[1].1.owner = PROGRAM_ID;
    let res = mollusk.process_instruction(&make_ix(0, 8, false, false), &bad_owner);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));
}

#[test]
fn stdlib_ids_match_solana_pubkeys() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: vec![1],
        },
        &[],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.return_data.len(), 11 * 32);

    let expected: [&str; 11] = [
        "11111111111111111111111111111111",
        "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
        "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
        "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
        "SysvarC1ock11111111111111111111111111111111",
        "SysvarRent111111111111111111111111111111111",
        "Sysvar1nstructions1111111111111111111111111",
        "SysvarEpochSchedu1e111111111111111111111111",
        "BPFLoaderUpgradeab1e11111111111111111111111",
        "ComputeBudget111111111111111111111111111111",
        "NativeLoader1111111111111111111111111111111",
    ];
    for (i, b58) in expected.iter().enumerate() {
        let want: Pubkey = b58.parse().unwrap();
        let got = Pubkey::new_from_array(res.return_data[i * 32..(i + 1) * 32].try_into().unwrap());
        assert_eq!(got, want, "ID mismatch at index {i} ({b58})");
    }

    // Also test STD_REQUIRE_TOKEN_PROGRAM / _TOKEN_2022_PROGRAM / _ATA_PROGRAM
    let tok: Pubkey = expected[1].parse().unwrap();
    let tok22: Pubkey = expected[2].parse().unwrap();
    let ata: Pubkey = expected[3].parse().unwrap();
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(tok, false),
            AccountMeta::new_readonly(tok22, false),
            AccountMeta::new_readonly(ata, false),
        ],
        data: vec![2],
    };
    let accts = vec![(tok, wallet(1)), (tok22, wallet(1)), (ata, wallet(1))];
    let res = mollusk.process_instruction(&ix, &accts);
    assert_eq!(res.program_result, ProgramResult::Success);

    // Swapping token and ata fails
    let bad_ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new_readonly(ata, false),
            AccountMeta::new_readonly(tok22, false),
            AccountMeta::new_readonly(tok, false),
        ],
        data: vec![2],
    };
    let res = mollusk.process_instruction(&bad_ix, &accts);
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));
}

#[test]
fn stdlib_struct_offsets_and_alignment() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data: vec![3],
        },
        &[],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    let out: Vec<u64> = (0..8)
        .map(|i| read_u64_le(&res.return_data, i * 8))
        .collect();
    // Packed: 0, 1, 33, size 34
    // Aligned starting at 8: A=8 (len 1 -> 9), B aligned 4 = 12 (len 4 -> 16), C aligned 8 = 16 (len 8 -> 24)
    assert_eq!(out, vec![0, 1, 33, 34, 8, 12, 16, 24]);
}

#[test]
fn stdlib_mem_inline_and_syscalls() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let mut data = vec![4u8];
    let payload: Vec<u8> = (1u8..=32u8).collect();
    data.extend_from_slice(&payload);

    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.return_data.len(), 48);
    assert_eq!(read_u64_le(&res.return_data, 0), 0, "memcmp equal");
    assert_ne!(read_u64_le(&res.return_data, 8), 0, "is_zero32 nonzero");
    assert_eq!(read_u64_le(&res.return_data, 16), 0, "is_zero32 after zero");
    assert_ne!(read_u64_le(&res.return_data, 24), 0, "memcmp unequal");
    // [0x55; 8], wrote "ABCD" at 0..4, memmoved 0..4 -> 2..6 => "ABABCD\x55\x55"
    assert_eq!(&res.return_data[32..40], b"ABABCD\x55\x55");
    assert_eq!(&res.return_data[40..48], &payload[0..8]);
}

#[test]
fn stdlib_math_checked_and_mul_div() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let run = |op: u8, a: u64, b: u64, c: u64| {
        let mut data = vec![5u8, op];
        data.extend_from_slice(&a.to_le_bytes());
        data.extend_from_slice(&b.to_le_bytes());
        data.extend_from_slice(&c.to_le_bytes());
        mollusk.process_instruction(
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: vec![],
                data,
            },
            &[],
        )
    };
    let ok_u64 = |op: u8, a: u64, b: u64, c: u64| -> u64 {
        let res = run(op, a, b, c);
        assert_eq!(
            res.program_result,
            ProgramResult::Success,
            "op {op} ({a}, {b}, {c})"
        );
        read_u64_le(&res.return_data, 0)
    };
    let fail = |op: u8, a: u64, b: u64, c: u64| {
        let res = run(op, a, b, c);
        assert!(
            matches!(res.program_result, ProgramResult::Failure(_)),
            "expected fail for op {op} ({a}, {b}, {c}), got {:?}",
            res.program_result
        );
    };

    // 0: CHECKED_ADD
    assert_eq!(ok_u64(0, 100, 250, 0), 350);
    assert_eq!(ok_u64(0, u64::MAX, 0, 0), u64::MAX);
    fail(0, u64::MAX, 1, 0);

    // 1: CHECKED_SUB
    assert_eq!(ok_u64(1, 250, 100, 0), 150);
    assert_eq!(ok_u64(1, 5, 5, 0), 0);
    fail(1, 5, 6, 0);

    // 2: CHECKED_MUL
    assert_eq!(ok_u64(2, 1_000_000, 2_000_000, 0), 2_000_000_000_000);
    fail(2, 1u64 << 40, 1u64 << 40, 0);

    // 3: CHECKED_DIV, 4: CHECKED_REM
    assert_eq!(ok_u64(3, 100, 7, 0), 14);
    fail(3, 100, 0, 0);
    assert_eq!(ok_u64(4, 100, 7, 0), 2);
    fail(4, 100, 0, 0);

    // 5: MIN, 6: MAX
    assert_eq!(ok_u64(5, 9, 4, 0), 4);
    assert_eq!(ok_u64(5, 4, 9, 0), 4);
    assert_eq!(ok_u64(6, 9, 4, 0), 9);
    assert_eq!(ok_u64(6, 4, 9, 0), 9);

    // 7: CEIL_DIV (including u64::MAX without overflow!)
    assert_eq!(ok_u64(7, 0, 5, 0), 0);
    assert_eq!(ok_u64(7, 9, 3, 0), 3);
    assert_eq!(ok_u64(7, 10, 3, 0), 4);
    assert_eq!(ok_u64(7, u64::MAX, 2, 0), 1u64 << 63);
    fail(7, 10, 0, 0);

    // 8: WIDENING_MUL
    let res = run(8, u64::MAX, u64::MAX, 0);
    assert_eq!(res.program_result, ProgramResult::Success);
    let expected_prod = (u64::MAX as u128) * (u64::MAX as u128);
    assert_eq!(read_u64_le(&res.return_data, 0), expected_prod as u64);
    assert_eq!(
        read_u64_le(&res.return_data, 8),
        (expected_prod >> 64) as u64
    );

    // 9: MUL_DIV (32-bit fast path + hi==0 fast path + radix-2^32 fast path + 128-bit fallback)
    assert_eq!(ok_u64(9, 1_000, 333, 10_000), 33);
    let cases = [
        // Radix-2^32 fast path: a*b >= 2^64, denom < 2^32 (bps / token decimals)
        (100_000_000_000_000, 1_000_000_000, 10_000),
        (u64::MAX, 9_999, 10_000),
        (u64::MAX - 1, 999_999_999, 1_000_000_000),
        // hi == 0 with inputs > 2^32
        (1u64 << 33, 1_000_000, 7),
        // General 128/64 fallback: denom >= 2^32, including high-bit denom > 2^63
        (u64::MAX, u64::MAX - 1, u64::MAX),
        (u64::MAX - 7, 1_000_000_000_000, 1_000_000_000_001),
        (1u64 << 63, (1u64 << 63) + 12345, (1u64 << 63) + 1),
        (
            0xffff_ffff_ffff_fffe,
            0x8000_0000_0000_0001,
            0x8000_0000_0000_0003,
        ),
    ];
    for (a, b, d) in cases {
        let want = ((a as u128 * b as u128) / d as u128) as u64;
        assert_eq!(ok_u64(9, a, b, d), want, "mul_div({a}, {b}, {d})");
        let want_ceil = ((a as u128 * b as u128).div_ceil(d as u128)) as u64;
        assert_eq!(
            ok_u64(10, a, b, d),
            want_ceil,
            "mul_div_ceil({a}, {b}, {d})"
        );
    }
    // Exact division in MUL_DIV_CEIL doesn't round up
    assert_eq!(ok_u64(10, 100, 200, 50), 400);
    assert_eq!(ok_u64(10, 100, 201, 50), 402);
    assert_eq!(ok_u64(10, 100, 201, 51), 395);
    // Overflow & div-by-zero
    fail(9, u64::MAX, u64::MAX, 1);
    fail(9, 10, 20, 0);
    fail(10, u64::MAX, u64::MAX, u64::MAX - 1);
    fail(10, 10, 20, 0);
}

#[test]
fn stdlib_sysvars_and_rent_min_balance() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mut mollusk = mollusk(elf);
    mollusk.sysvars.clock.slot = 123_456;
    mollusk.sysvars.clock.unix_timestamp = 1_700_000_000;
    mollusk.sysvars.last_restart_slot.last_restart_slot = 99_999;

    for threshold in [1.0_f64, 2.0_f64, 1.5_f64, 2.25_f64] {
        #[allow(deprecated)]
        {
            mollusk.sysvars.rent.exemption_threshold = threshold.to_le_bytes();
        }
        for space in [0u64, 41, 165, 10_000] {
            let mut data = vec![6u8];
            data.extend_from_slice(&space.to_le_bytes());
            let res = mollusk.process_instruction(
                &Instruction {
                    program_id: PROGRAM_ID,
                    accounts: vec![],
                    data,
                },
                &[],
            );
            assert_eq!(
                res.program_result,
                ProgramResult::Success,
                "{:?}",
                res.raw_result
            );
            assert_eq!(read_u64_le(&res.return_data, 0), 123_456);
            assert_eq!(read_u64_le(&res.return_data, 8), 1_700_000_000);
            assert_eq!(
                read_u64_le(&res.return_data, 16),
                mollusk.sysvars.rent.minimum_balance(space as usize),
                "rent mismatch for threshold={threshold}, space={space}"
            );
            assert_eq!(
                read_u64_le(&res.return_data, 24),
                mollusk.sysvars.rent.lamports_per_byte
            );
            assert_eq!(
                read_u64_le(&res.return_data, 32),
                mollusk.sysvars.epoch_schedule.slots_per_epoch
            );
            assert_eq!(read_u64_le(&res.return_data, 40), 99_999);
        }
    }
}

#[test]
fn stdlib_account_mutations() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let a_key = Pubkey::new_from_array([20u8; 32]);
    let b_key = Pubkey::new_from_array([21u8; 32]);
    let acct_a = Account {
        lamports: 5_000_000,
        data: vec![0xaa; 32],
        owner: PROGRAM_ID,
        ..Account::default()
    };
    let acct_b = wallet(1_000_000);

    // Direct lamport transfer
    let mut data = vec![7u8];
    data.extend_from_slice(&500_000u64.to_le_bytes());
    data.push(0);
    let ix = Instruction {
        program_id: PROGRAM_ID,
        accounts: vec![
            AccountMeta::new(a_key, false),
            AccountMeta::new(b_key, false),
        ],
        data,
    };
    let res = mollusk.process_instruction(&ix, &[(a_key, acct_a.clone()), (b_key, acct_b.clone())]);
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.get_account(&a_key).unwrap().lamports, 4_500_000);
    assert_eq!(res.get_account(&b_key).unwrap().lamports, 1_500_000);

    // Self-transfer aliasing is a safe no-op (no lamport inflation)
    let mut data = vec![7u8];
    data.extend_from_slice(&500_000u64.to_le_bytes());
    data.push(1);
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data,
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.get_account(&a_key).unwrap().lamports, 5_000_000);

    // Insufficient funds fails
    let mut data = vec![7u8];
    data.extend_from_slice(&9_000_000u64.to_le_bytes());
    data.push(0);
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data,
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Safe close: drains lamports, zeroes data, clears len, reassigns owner to System
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data: vec![8, 0],
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    let closed = res.get_account(&a_key).unwrap();
    assert_eq!(closed.lamports, 0);
    assert_eq!(closed.data.len(), 0);
    assert_eq!(closed.owner, system_program::ID);
    assert_eq!(res.get_account(&b_key).unwrap().lamports, 6_000_000);

    // Self-close rejected
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(a_key, false),
                AccountMeta::new(b_key, false),
            ],
            data: vec![8, 1],
        },
        &[(a_key, acct_a.clone()), (b_key, acct_b.clone())],
    );
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));

    // Realloc grow with zero-init & shrink & exceed MAX_GROWTH
    let mut data = vec![9u8, 1];
    data.extend_from_slice(&64u64.to_le_bytes());
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a.clone())],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    let grown = res.get_account(&a_key).unwrap();
    assert_eq!(grown.data.len(), 64);
    assert_eq!(&grown.data[..32], &[0xaa; 32]);
    assert_eq!(&grown.data[32..], &[0u8; 32]);

    // Shrink via STD_ACCT_REALLOC
    let mut data = vec![9u8, 0];
    data.extend_from_slice(&16u64.to_le_bytes());
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a.clone())],
    );
    assert_eq!(res.program_result, ProgramResult::Success);
    assert_eq!(res.get_account(&a_key).unwrap().data.len(), 16);

    // Exceeding MAX_GROWTH (10240) fails
    let mut data = vec![9u8, 0];
    data.extend_from_slice(&20_000u64.to_le_bytes());
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new(a_key, false)],
            data,
        },
        &[(a_key, acct_a)],
    );
    assert!(matches!(res.program_result, ProgramResult::Failure(_)));
}

#[test]
fn stdlib_cpi_sys_signed_alloc_assign_and_signers() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let (pda, bump) = Pubkey::find_program_address(&[b"pda"], &PROGRAM_ID);
    let dest = Pubkey::new_from_array([30u8; 32]);

    // 10: STD_SYS_TRANSFER_SIGNED (PDA transfers 400_000 lamports out to dest)
    let mut data = vec![10u8, bump];
    data.extend_from_slice(&400_000u64.to_le_bytes());
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(pda, false),
                AccountMeta::new(dest, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data,
        },
        &[
            (pda, wallet(2_000_000)),
            (dest, wallet(0)),
            (system_program::ID, system_account()),
        ],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    assert_eq!(res.get_account(&pda).unwrap().lamports, 1_600_000);
    assert_eq!(res.get_account(&dest).unwrap().lamports, 400_000);

    // 11: STD_SYS_ALLOCATE + STD_SYS_ASSIGN on a pre-funded PDA
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data: vec![11u8, bump],
        },
        &[
            (pda, wallet(10_000_000)),
            (system_program::ID, system_account()),
        ],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    let claimed = res.get_account(&pda).unwrap();
    assert_eq!(claimed.owner, PROGRAM_ID);
    assert_eq!(claimed.data.len(), 41);
    assert_eq!(claimed.lamports, 10_000_000);

    // 12: STD_CPI_SIGNERS_BEGIN / PUSH / PTR with CreateAccount
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(OWNER, true),
                AccountMeta::new(pda, false),
                AccountMeta::new_readonly(system_program::ID, false),
            ],
            data: vec![12u8, bump],
        },
        &[
            (OWNER, wallet(10_000_000)),
            (pda, wallet(0)),
            (system_program::ID, system_account()),
        ],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    let created = res.get_account(&pda).unwrap();
    assert_eq!(created.owner, PROGRAM_ID);
    assert_eq!(created.data.len(), 32);
    assert_eq!(created.lamports, 2_000_000);
}

#[test]
fn stdlib_spl_cpis_and_return_data() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let Some(echo_elf) = build_echo_fixture() else {
        return;
    };
    let loader: Pubkey = "BPFLoaderUpgradeab1e11111111111111111111111"
        .parse()
        .unwrap();
    let mut mollusk = mollusk(elf);
    mollusk.add_program_with_loader_and_elf(&ECHO_PROGRAM_ID, &loader, echo_elf);

    let keys: Vec<Pubkey> = (40u8..46u8)
        .map(|b| Pubkey::new_from_array([b; 32]))
        .collect();
    let echo_acct = Account {
        lamports: 1,
        data: vec![],
        owner: loader,
        executable: true,
        rent_epoch: 0,
    };

    // Helper: invoke ix_spl_cpi(sub_op) and verify returning program id + echo payload
    let check_spl = |sub_op: u8, want_n: u8, want_flags: &[(u8, u8)], want_ix_data: &[u8]| {
        let mut metas = vec![
            AccountMeta::new(keys[0], true),
            AccountMeta::new(keys[1], false),
            AccountMeta::new(keys[2], true),
            AccountMeta::new(keys[3], true),
        ];
        let mut accts = vec![
            (keys[0], wallet(1_000)),
            (keys[1], wallet(1_000)),
            (keys[2], wallet(1_000)),
            (keys[3], wallet(1_000)),
        ];
        if sub_op >= 5 {
            metas.push(AccountMeta::new_readonly(keys[4], false));
            metas.push(AccountMeta::new_readonly(keys[5], false));
            accts.push((keys[4], wallet(1_000)));
            accts.push((keys[5], wallet(1_000)));
        }
        metas.push(AccountMeta::new_readonly(ECHO_PROGRAM_ID, false));
        accts.push((ECHO_PROGRAM_ID, echo_acct.clone()));

        let res = mollusk.process_instruction(
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: metas,
                data: vec![13, sub_op],
            },
            &accts,
        );
        assert_eq!(
            res.program_result,
            ProgramResult::Success,
            "sub_op {sub_op}: {:?}",
            res.raw_result
        );
        // First 32 bytes: returning program id captured by STD_GET_RETURN_DATA
        assert_eq!(&res.return_data[..32], ECHO_PROGRAM_ID.as_ref());
        let echo = &res.return_data[32..];
        assert_eq!(echo[0], want_n, "account count for sub_op {sub_op}");
        for (i, &(w, s)) in want_flags.iter().enumerate() {
            assert_eq!(
                (echo[1 + 2 * i], echo[2 + 2 * i]),
                (w, s),
                "flags for sub_op {sub_op} acct {i}"
            );
        }
        let ix_start = 1 + 2 * (want_n as usize);
        assert_eq!(
            &echo[ix_start..],
            want_ix_data,
            "ix data for sub_op {sub_op}"
        );
    };

    // 0: STD_SPL_TRANSFER (amount = 777)
    let mut d = vec![3u8];
    d.extend_from_slice(&777u64.to_le_bytes());
    check_spl(0, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 1: STD_SPL_TRANSFER_CHECKED (amount = 888, decimals = 6)
    let mut d = vec![12u8];
    d.extend_from_slice(&888u64.to_le_bytes());
    d.push(6);
    check_spl(1, 4, &[(1, 0), (0, 0), (1, 0), (0, 1)], &d);

    // 2: STD_SPL_MINT_TO (amount = 999)
    let mut d = vec![7u8];
    d.extend_from_slice(&999u64.to_le_bytes());
    check_spl(2, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 3: STD_SPL_BURN (amount = 111)
    let mut d = vec![8u8];
    d.extend_from_slice(&111u64.to_le_bytes());
    check_spl(3, 3, &[(1, 0), (1, 0), (0, 1)], &d);

    // 4: STD_SPL_CLOSE_ACCOUNT
    check_spl(4, 3, &[(1, 0), (1, 0), (0, 1)], &[9]);

    // 5: STD_ATA_CREATE
    check_spl(
        5,
        6,
        &[(1, 1), (1, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
        &[0],
    );

    // 6: STD_ATA_CREATE_IDEMPOTENT
    check_spl(
        6,
        6,
        &[(1, 1), (1, 0), (0, 0), (0, 0), (0, 0), (0, 0)],
        &[1],
    );
}

#[test]
fn stdlib_log_all_syscalls() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    let key = Pubkey::new_from_array([50u8; 32]);
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new_readonly(key, false)],
            data: vec![14],
        },
        &[(key, wallet(1))],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
}

#[test]
fn stdlib_hash_and_merkle_verify() {
    let Some(elf) = build_stdlib_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    // Hash "abc" with SHA-256, Keccak-256, and Blake3
    let mut data = vec![15u8];
    data.extend_from_slice(b"abc");
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![],
            data,
        },
        &[],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    assert_eq!(res.return_data.len(), 96);
    assert_eq!(
        &res.return_data[0..32],
        &hex_bytes("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")[..]
    );
    assert_eq!(
        &res.return_data[32..64],
        &hex_bytes("4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")[..]
    );
    assert_eq!(
        &res.return_data[64..96],
        &hex_bytes("6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")[..]
    );

    // 4-leaf sorted-pair SHA-256 Merkle tree vectors
    let leaf0: [u8; 32] = [
        210, 219, 240, 6, 249, 109, 208, 80, 68, 168, 246, 61, 143, 17, 143, 35, 146, 91, 164, 204,
        87, 80, 248, 182, 200, 226, 135, 253, 80, 108, 129, 136,
    ];
    let leaf1: [u8; 32] = [
        65, 64, 191, 14, 133, 105, 237, 3, 236, 131, 136, 113, 255, 47, 25, 14, 155, 62, 168, 107,
        192, 131, 215, 233, 144, 16, 73, 247, 95, 0, 232, 85,
    ];
    let leaf2: [u8; 32] = [
        100, 152, 55, 221, 203, 126, 25, 103, 8, 109, 125, 53, 170, 239, 123, 151, 92, 81, 56, 21,
        217, 111, 198, 231, 0, 21, 233, 58, 43, 254, 15, 154,
    ];
    let leaf3: [u8; 32] = [
        159, 222, 86, 195, 118, 118, 11, 211, 153, 184, 46, 184, 86, 146, 41, 162, 223, 241, 146,
        25, 65, 26, 199, 17, 84, 223, 234, 178, 207, 80, 36, 84,
    ];
    let n01: [u8; 32] = [
        112, 238, 195, 62, 193, 229, 94, 220, 246, 21, 10, 45, 144, 252, 143, 62, 132, 65, 235,
        190, 203, 207, 154, 251, 132, 252, 183, 168, 181, 18, 167, 46,
    ];
    let n23: [u8; 32] = [
        225, 76, 163, 182, 246, 30, 89, 179, 65, 46, 36, 231, 102, 30, 227, 155, 13, 62, 243, 79,
        163, 175, 248, 73, 122, 232, 194, 137, 127, 216, 242, 213,
    ];
    let root: [u8; 32] = [
        137, 3, 130, 160, 27, 169, 155, 107, 250, 212, 111, 170, 188, 141, 80, 225, 49, 24, 66,
        166, 40, 245, 223, 85, 237, 134, 232, 149, 234, 134, 114, 197,
    ];

    let verify = |r: &[u8; 32], leaf: &[u8; 32], proof: &[[u8; 32]]| {
        let mut data = vec![16u8];
        data.extend_from_slice(r);
        data.extend_from_slice(leaf);
        data.push(proof.len() as u8);
        for p in proof {
            data.extend_from_slice(p);
        }
        mollusk.process_instruction(
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: vec![],
                data,
            },
            &[],
        )
    };

    // Valid proofs for all 4 leaves (exercises both cur < sib and cur > sib branches!)
    assert_eq!(
        verify(&root, &leaf0, &[leaf1, n23]).program_result,
        ProgramResult::Success
    );
    assert_eq!(
        verify(&root, &leaf1, &[leaf0, n23]).program_result,
        ProgramResult::Success
    );
    assert_eq!(
        verify(&root, &leaf2, &[leaf3, n01]).program_result,
        ProgramResult::Success
    );
    assert_eq!(
        verify(&root, &leaf3, &[leaf2, n01]).program_result,
        ProgramResult::Success
    );

    // Depth-0 proof (leaf == root)
    assert_eq!(
        verify(&leaf0, &leaf0, &[]).program_result,
        ProgramResult::Success
    );

    // Tampered leaf fails
    let mut bad_leaf = leaf0;
    bad_leaf[0] ^= 1;
    assert!(matches!(
        verify(&root, &bad_leaf, &[leaf1, n23]).program_result,
        ProgramResult::Failure(_)
    ));

    // Tampered proof fails
    assert!(matches!(
        verify(&root, &leaf0, &[leaf2, n23]).program_result,
        ProgramResult::Failure(_)
    ));

    // Tampered root fails
    let mut bad_root = root;
    bad_root[31] ^= 1;
    assert!(matches!(
        verify(&bad_root, &leaf0, &[leaf1, n23]).program_result,
        ProgramResult::Failure(_)
    ));
}

fn build_r2_entry_fixture() -> Option<&'static [u8]> {
    static ELF: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    ELF.get_or_init(|| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let fixture = root.join("tests/mollusk");
        build_program(
            "r2-entry",
            &fixture.join("charybdis.toml"),
            &fixture.join("src/r2_entry/r2_entry.s"),
        )
    })
    .as_deref()
}

#[test]
fn pinocchio_v012_simd0449_entrypoint_and_macros() {
    let Some(elf) = build_r2_entry_fixture() else {
        return;
    };
    let mollusk = mollusk(elf);

    // 1. O(1) SIMD-0449 account access across 16 accounts (including a duplicate!)
    //    compared directly against linear walk STD_ACCT_NTH.
    let keys: Vec<Pubkey> = (60u8..75u8)
        .map(|b| Pubkey::new_from_array([b; 32]))
        .collect();
    let mut metas: Vec<AccountMeta> = keys
        .iter()
        .map(|k| AccountMeta::new_readonly(*k, false))
        .collect();
    // Position 15 duplicates account 3 — SIMD-0449 resolves it directly to acct[3]!
    metas.push(AccountMeta::new_readonly(keys[3], false));

    let accts: Vec<(Pubkey, Account)> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| {
            (
                *k,
                Account {
                    lamports: 1_000,
                    data: vec![i as u8; 16 + i * 3],
                    owner: system_program::ID,
                    ..Account::default()
                },
            )
        })
        .collect();

    // Direct O(1) lookup of account 14 (unique) and account 15 (duplicate of 3)
    for (idx, want_key) in [(14u8, keys[14]), (15u8, keys[3])] {
        let direct = mollusk.process_instruction(
            &Instruction {
                program_id: PROGRAM_ID,
                accounts: metas.clone(),
                data: vec![0, idx],
            },
            &accts,
        );
        assert_eq!(
            direct.program_result,
            ProgramResult::Success,
            "direct idx {idx}: {:?}",
            direct.raw_result
        );
        assert_eq!(&direct.return_data[0..32], PROGRAM_ID.as_ref());
        assert_eq!(&direct.return_data[32..64], keys[0].as_ref());
        assert_eq!(&direct.return_data[64..96], want_key.as_ref());

        if idx == 14 {
            let walked = mollusk.process_instruction(
                &Instruction {
                    program_id: PROGRAM_ID,
                    accounts: metas.clone(),
                    data: vec![1, idx],
                },
                &accts,
            );
            assert_eq!(walked.program_result, ProgramResult::Success);
            assert_eq!(direct.return_data, walked.return_data);
            eprintln!(
                "16-account lookup CU: SIMD-0449 direct {} vs linear walk {}",
                direct.compute_units_consumed, walked.compute_units_consumed
            );
            assert!(
                direct.compute_units_consumed < walked.compute_units_consumed,
                "SIMD-0449 direct lookup must beat linear walk"
            );
        }
    }

    // 2. Pinocchio v0.12 original_data_len snapshot + multi-realloc guard:
    //    start with 100 bytes; two reallocs to 5100 then 10340 (== 100 + 10240) pass;
    //    two reallocs to 6100 then 12100 (> 100 + 10240) fail on the second realloc!
    let r_key = Pubkey::new_from_array([80u8; 32]);
    let pad_keys: Vec<Pubkey> = (81u8..86u8)
        .map(|b| Pubkey::new_from_array([b; 32]))
        .collect();
    let mut r_metas = vec![AccountMeta::new(r_key, false)];
    let mut r_accts = vec![(
        r_key,
        Account {
            lamports: 100_000_000,
            data: vec![0x5a; 100],
            owner: PROGRAM_ID,
            ..Account::default()
        },
    )];
    // Include 5 extra accounts so STD_ACCT_SNAPSHOT_ALL exercises both the 4x loop and tail
    for k in &pad_keys {
        r_metas.push(AccountMeta::new_readonly(*k, false));
        r_accts.push((*k, wallet(1_000)));
    }

    let mut ok_data = vec![2u8];
    ok_data.extend_from_slice(&5_100u64.to_le_bytes());
    ok_data.extend_from_slice(&10_340u64.to_le_bytes());
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: r_metas.clone(),
            data: ok_data,
        },
        &r_accts,
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    let resized = res.get_account(&r_key).unwrap();
    assert_eq!(resized.data.len(), 10_340);
    assert_eq!(&resized.data[..100], &[0x5a; 100]);
    assert!(resized.data[100..].iter().all(|&b| b == 0));

    let mut bad_data = vec![2u8];
    bad_data.extend_from_slice(&6_100u64.to_le_bytes());
    bad_data.extend_from_slice(&12_100u64.to_le_bytes());
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: r_metas,
            data: bad_data,
        },
        &r_accts,
    );
    assert!(
        matches!(res.program_result, ProgramResult::Failure(_)),
        "multi-realloc beyond orig + MAX_GROWTH must fail"
    );

    // 3. STD_IS_OWNED_BY before and after STD_ACCT_CLOSE (no stale owner reference)
    let dest = Pubkey::new_from_array([89u8; 32]);
    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![
                AccountMeta::new(r_key, false),
                AccountMeta::new(dest, false),
            ],
            data: vec![3],
        },
        &[
            (
                r_key,
                Account {
                    lamports: 1_000_000,
                    data: vec![1, 2, 3, 4],
                    owner: PROGRAM_ID,
                    ..Account::default()
                },
            ),
            (dest, wallet(500)),
        ],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    assert_eq!(res.return_data, vec![1, 0, 1, 0]);

    // 4. Instructions sysvar LE introspection (STD_IX_SYSVAR_COUNT / CURRENT_INDEX / AT)
    let ixs_key = Pubkey::new_from_array([90u8; 32]);
    // 2 instructions: offsets at [2..4]=6 and [4..6]=10; payloads u32 at 6 and 10; current=1 at [14..16]
    let mut ixs_data = Vec::new();
    ixs_data.extend_from_slice(&2u16.to_le_bytes()); // num_instructions = 2
    ixs_data.extend_from_slice(&6u16.to_le_bytes()); // offset[0] = 6
    ixs_data.extend_from_slice(&10u16.to_le_bytes()); // offset[1] = 10
    ixs_data.extend_from_slice(&0x11223344u32.to_le_bytes()); // ix[0] bytes
    ixs_data.extend_from_slice(&0x55667788u32.to_le_bytes()); // ix[1] bytes
    ixs_data.extend_from_slice(&1u16.to_le_bytes()); // current_index = 1

    let res = mollusk.process_instruction(
        &Instruction {
            program_id: PROGRAM_ID,
            accounts: vec![AccountMeta::new_readonly(ixs_key, false)],
            data: vec![4, 1],
        },
        &[(
            ixs_key,
            Account {
                lamports: 1,
                data: ixs_data,
                owner: system_program::ID,
                ..Account::default()
            },
        )],
    );
    assert_eq!(
        res.program_result,
        ProgramResult::Success,
        "{:?}",
        res.raw_result
    );
    assert_eq!(
        u16::from_le_bytes(res.return_data[0..2].try_into().unwrap()),
        2
    );
    assert_eq!(
        u16::from_le_bytes(res.return_data[2..4].try_into().unwrap()),
        1
    );
    assert_eq!(
        u32::from_le_bytes(res.return_data[4..8].try_into().unwrap()),
        0x55667788
    );
}
